import { test } from "node:test";
import { strict as assert } from "node:assert";
import { validateReview, formatReview, reviewPrompt, inlineText, fenceLanguage, salvageFindings} from "../../review/review";
const source = 'return Response.status(404).entity("{\\"error\\":\\"" + e.getTenantId() + "\\"}").build();';
function finding(title:string,evidence:string) { return {title,severity:"high",evidence,fix:"Use a JSON DTO",regressionTest:"Test tenant ID with a quote"}; }
test("rejects SQL injection claim without SQL sink", () => {
  const result = validateReview(JSON.stringify({findings:[finding("SQL Injection",source)]}),source);
  assert.equal(result.findings.length,0);assert.equal(result.rejected,1);
});
test("keeps SQL injection claim when the query string is SELECT *", () => {
  const js = `db.query("SELECT * FROM books WHERE author = '" + author + "'", cb);`;
  const result = validateReview(JSON.stringify({findings:[finding("SQL Injection",js)]}),js);
  assert.equal(result.findings.length,1);
});
test("rejects a mutable default claim only when no def has a mutable default", () => {
  const guarded = {path: "events.py", text: "def add_event(event, events=None):\n    if events is None:\n        events = []\n    events.append(event)"};
  const shared = {path: "events.py", text: "def add_event(event,\n              events=[]):\n    events.append(event)"};
  const claim = (src: {path: string; text: string}) => validateReview(JSON.stringify({findings: [finding("Mutable default argument", "events.append(event)")]}), [src]);
  assert.equal(claim(guarded).findings.length, 0);
  assert.equal(claim(shared).findings.length, 1);
});
test("rejects a YAML deserialization claim when only yaml.safe_load is used", () => {
  const claim = (text: string) => validateReview(JSON.stringify({findings: [finding("Unsafe YAML deserialization", "return yaml" + text.split("return yaml")[1])]}), [{path: "config.py", text}]);
  assert.equal(claim("import yaml\ndef load(text):\n    return yaml.safe_load(text)").findings.length, 0);
  assert.equal(claim("import yaml\ndef load(text):\n    return yaml.load(text)").findings.length, 1);
});
test("rejects an integer overflow claim only when the language or the code rules it out", () => {
  const claim = (path: string, text: string, evidence: string) =>
    validateReview(JSON.stringify({findings: [finding("Integer overflow in total", evidence)]}), [{path, text}]).findings.length;
  assert.equal(claim("Price.java", "long total(int q, int c) {\n  return q * c;\n}", "return q * c;"), 1);
  assert.equal(claim("Price.java", "long total(int q, int c) {\n  return (long) q * c;\n}", "return (long) q * c;"), 0);
  assert.equal(claim("Totals.java", "long total = 0;\nfor (int v : values) total += v;", "for (int v : values) total += v;"), 0);
  assert.equal(claim("Totals.java", "long total = 0;\nfor (int v : values)\n  total += values[i];", "  total += values[i];"), 0);
  assert.equal(claim("Totals.java", "int total = 0;\nfor (int v : values)\n  total += values[i];", "  total += values[i];"), 1);
  assert.equal(claim("price.py", "def total(q, c):\n    return q * c", "return q * c"), 0);
  assert.equal(claim("port.js", "const port = Number(raw) * 1;", "const port = Number(raw) * 1;"), 0);
  assert.equal(claim("hash.js", "let h = 0;\nh = (h << 5) - h + c;", "h = (h << 5) - h + c;"), 1);
});
test("rejects XSS, command injection, prototype pollution and division claims the code rules out", () => {
  const claim = (title: string, path: string, text: string, line: number) =>
    validateReview(JSON.stringify({findings: [{title, severity: "high", path, startLine: line, endLine: line, fix: "f", regressionTest: "r"}]}), [{path, text}]).findings.length;
  assert.equal(claim("DOM XSS via name", "a.js", "el.textContent = 'Hi ' + name;", 1), 0);
  assert.equal(claim("DOM XSS via name", "a.js", "el.textContent = '';\nel.innerHTML = name;", 1), 1);
  assert.equal(claim("Command injection via filename", "a.py", "import subprocess\nsubprocess.run([\"cat\", \"--\", name], check=True)", 2), 0);
  assert.equal(claim("Command injection via filename", "a.py", "import subprocess\nsubprocess.run([\"sh\", \"-c\", \"cat \" + name], shell=True)", 2), 1);
  assert.equal(claim("Command injection via host", "a.js", "execFile(\"ping\", [\"-c\", \"1\", host], done);", 1), 0);
  assert.equal(claim("Command injection via host", "a.js", "exec(\"ping -c 1 \" + host, done);", 1), 1);
  const merge = (filter: string) => "function merge(t, s) {\n  for (const k of Object.keys(s)) {\n    " + filter + "\n    t[k] = s[k];\n  }\n}";
  assert.equal(claim("Prototype pollution via key", "m.js", merge("if (k === \"__proto__\" || k === \"constructor\") continue;"), 4), 0);
  assert.equal(claim("Prototype pollution via key", "m.js", merge("if (k === \"__proto__\") continue;"), 4), 1, "constructor.prototype still pollutes");
  assert.equal(claim("Division by zero when total is zero", "P.cs", "if (total <= 0) return 0;\nreturn done * 100.0 / total;", 1), 0);
  assert.equal(claim("Division by zero when total is zero", "P.cs", "if (done <= 0) return 0;\nreturn done * 100.0 / total;", 1), 1);
});
test("rejects a path traversal claim only when the path is checked to stay inside its directory", () => {
  const claim = (text: string) => validateReview(JSON.stringify({findings: [finding("Path traversal via name", "http.ServeFile(w, r, filepath.Join(baseDir, name))")]}), [{path: "download.go", text}]);
  const sink = "func Serve(w http.ResponseWriter, r *http.Request, name string) {\n";
  assert.equal(claim(sink + "\tif !filepath.IsLocal(name) { return }\n\thttp.ServeFile(w, r, filepath.Join(baseDir, name))\n}").findings.length, 0);
  assert.equal(claim(sink + "\thttp.ServeFile(w, r, filepath.Join(baseDir, name))\n}").findings.length, 1);
  const js = (check: string) => validateReview(JSON.stringify({findings: [finding("Directory traversal", "fs.readFile(file, cb)")]}),
    [{path: "a.js", text: `const file = path.resolve(DIR, name);\nif (!file.startsWith(${check})) return;\nfs.readFile(file, cb);`}]);
  assert.equal(js("DIR + path.sep").findings.length, 0);
  assert.equal(js("DIR").findings.length, 1, "a prefix check without the separator still lets /srv/public-evil through");
});
test("rejects fabricated evidence", () => {
  const result = validateReview(JSON.stringify({findings:[finding("JSON escaping","this code does not exist")]}),source);
  assert.equal(result.findings.length,0);
});
test("keeps source-grounded finding as potential only", () => {
  const result = validateReview(JSON.stringify({findings:[finding("Unsafe JSON string concatenation",source)]}),source);
  assert.equal(result.findings.length,1);assert.equal(result.findings[0].status,"potential");
  assert.match(formatReview(result),/not confirmed/);
});
test("handles malformed JSON safely",()=>assert.match(formatReview(validateReview("invalid",source)),/not verified/));
test("review prompt requires source evidence",()=>assert.match(reviewPrompt("review",source),/exact verbatim substring/));

test("review prompt covers language-specific correctness",()=>{
 const files=[{path:"main.go",text:"func f() error { return nil }"},{path:"worker.rs",text:"fn main() {}"},{path:"handler.py",text:"def run(x): return x"}];
 const prompt=reviewPrompt("review correctness",files);
 for(const term of ["Java/Kotlin","JavaScript/TypeScript","Python","Go ignored errors","Rust Result/Option","C/C++","C#","SQL joins","shell quoting"])assert.ok(prompt.includes(term),term);
 for(const file of files)assert.ok(prompt.includes(file.path));
 assert.match(prompt,/A clean review is allowed/);
});
import { asksForExplanation} from "../../review/review";
test("explanation requests are not treated as bug reviews", () => {
  assert.equal(asksForExplanation("explain me the code"), true);
  assert.equal(asksForExplanation("τι κάνει αυτός ο κώδικας;"), true);
  assert.equal(asksForExplanation("explain and find bugs"), false);
  assert.equal(asksForExplanation("can you check code?"), false);
});
test("review location is shown relative to the workspace, not as a file URI", () => {
  const js = `db.query("SELECT * FROM books WHERE author = '" + author + "'", cb);`;
  const result = validateReview(JSON.stringify({findings:[{...finding("SQL Injection",js), path:"file:///home/dev/shop/src/books.js"}]}),[{path:"file:///home/dev/shop/src/books.js",text:js}]);
  const text = formatReview(result, p => p.replace("file:///home/dev/shop/", ""));
  assert.match(text, /\*\*Location:\*\* .src\/books\.js:1./);
  assert.doesNotMatch(text, /file:/);
});

test("model text keeps comparison operators visible in Markdown", () => {
  assert.equal(inlineText("change i <= n to i < n, not <b>"), "change i &lt;= n to i &lt; n, not &lt;b&gt;");
});
test("evidence fence follows the file language", () => {
  assert.deepEqual([fenceLanguage("src/books.js"), fenceLanguage("app.PY"), fenceLanguage("A.java"), fenceLanguage(undefined), fenceLanguage("x.unknown")], ["javascript", "python", "java", "", ""]);
});

test("a review cut off by the token limit keeps its complete findings and the finished fields of the last one", () => {
  const source = {path: "A.java", text: "class A {\n  String name(String s) {\n    return s.trim();\n  }\n}"};
  const finding = '{"title":"Null dereference of s","severity":"high","startLine":3,"endLine":3,"fix":"Check s for null","regressionTest":"name(null)","path":"A.java"}';
  const cut = '{"findings":[' + finding + ',{"title":"Second","severity":"low","startLine":3,"endLine":3,"fix":"x","path":"A.java","regressionTest":"assert a;\\nassert a;\\nass';
  assert.equal(salvageFindings(cut)?.findings.length, 2);
  assert.deepEqual((salvageFindings(cut)?.findings[1] as {title: string}).title, "Second");
  const result = validateReview(cut, [source]);
  assert.equal(result.error, undefined);
  assert.ok(result.findings.some(f => f.title === "Null dereference of s"));
  assert.equal(salvageFindings('{"findings":[{"title":"x'), undefined);
});
test("disputed findings appear in a separate low-confidence Possible section with location and fix", () => {
  const text = formatReview({findings: [], rejected: 0, verifierRejected: 1,
    disputed: [{...finding("Integer overflow in total", "return price * qty;"), path: "Price.java", line: 3, status: "potential", verification: "unverified"}]});
  assert.match(text, /#### Possible \(low confidence\)[\s\S]*- \*\*Integer overflow in total\*\* · `Price\.java:3` · high\n  Use a JSON DTO/);
  assert.doesNotMatch(formatReview({findings: [], rejected: 0}), /Possible/);
});
test("rejects claims the code contradicts: an exception reaching the caller, a checked Go error, a guarded division; keeps the real ones", () => {
  const kept = (title: string, evidence: string, code: string) => validateReview(JSON.stringify({findings: [finding(title, evidence)]}), code).findings.length;
  assert.equal(kept("JSON.parse can throw SyntaxError for malformed JSON", "JSON.parse(raw)", "const data = JSON.parse(raw);"), 0);
  assert.equal(kept("Potential IOException if file is inaccessible", "File.ReadAllText(path)", "var t = File.ReadAllText(path);"), 0);
  const checked = "data, err := os.ReadFile(path)\nif err := json.Unmarshal(data, &cfg); err != nil {\n  return cfg, err\n}";
  assert.equal(kept("JSON unmarshal error not handled", "json.Unmarshal(data, &cfg)", checked), 0);
  const ignored = "data, err := os.ReadFile(path)\njson.Unmarshal(data, &cfg)\nreturn cfg, nil";
  assert.equal(kept("JSON unmarshal error not handled", "json.Unmarshal(data, &cfg)", ignored), 1);
  assert.equal(kept("Division by zero when total is zero", "completed * 100.0 / total", "if (total <= 0) return 0;\nreturn completed * 100.0 / total;"), 0);
  assert.equal(kept("Division by zero when total is zero", "completed * 100.0 / total", "return completed * 100.0 / total;"), 1);
});
