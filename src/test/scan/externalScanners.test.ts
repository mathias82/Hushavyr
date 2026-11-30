import {test} from "node:test";
import assert from "node:assert/strict";
import {parseScannerOutput,runScanner,dropIdentifierLeaks} from "../../scan/externalScanners";
import {mkdtemp,writeFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
test("Semgrep parses locations without exposing source snippets",()=>{
 const output=JSON.stringify({results:[{check_id:"local.rule",path:"src/a.ts",start:{line:7},extra:{severity:"WARNING",lines:"SECRET"}}]});
 assert.deepEqual(parseScannerOutput("semgrep",output,"/repo"),[{tool:"semgrep",rule:"local.rule",severity:"WARNING",path:"src/a.ts",line:7}]);
 assert.doesNotMatch(JSON.stringify(parseScannerOutput("semgrep",output,"/repo")),/SECRET/);
});
test("Gitleaks excludes secrets and traversal paths",()=>{
 const output=JSON.stringify([{RuleID:"generic",File:"src/a.env",StartLine:3,Secret:"PRIVATE"},{RuleID:"other",File:"../outside",StartLine:1}]);
 const findings=parseScannerOutput("gitleaks",output,"/repo");
 assert.equal(findings.length,1);
 assert.equal(findings[0].line,3);
 assert.doesNotMatch(JSON.stringify(findings),/PRIVATE/);
});

test("missing bundled Semgrep rules fail safely before invoking CLI",async()=>{
 const result=await runScanner("semgrep",process.cwd(),"/nonexistent/hushavyr-rules.yml");
 assert.equal(result.status,"failed");
 assert.equal(result.reason,"rules-missing");
 assert.deepEqual(result.findings,[]);
});
test("bundled rules cover Java JavaScript TypeScript and Python",()=>{
 const {readFileSync}=require("node:fs") as typeof import("node:fs");
 const {join}=require("node:path") as typeof import("node:path");
 const yaml=readFileSync(join(__dirname,"../../../rules/hushavyr-review.yml"),"utf8");
 for(const language of ["java","javascript","typescript","python"])assert.match(yaml,new RegExp(language));
 assert.match(yaml,/hushavyr.java-sql-concatenation/);
 assert.match(yaml,/InsecureTrustManagerFactory/);
});
test("bundled Hushavyr Semgrep rules get a short id and their own advice",()=>{
 const output=JSON.stringify({results:[{check_id:"Users.me..vscode.extensions.mathias82.hushavyr-0.0.30.rules.hushavyr.js-dom-xss",path:"a.js",start:{line:3},extra:{severity:"WARNING",message:"XSS via innerHTML",metadata:{fix:"Use textContent."}}}]});
 assert.deepEqual(parseScannerOutput("semgrep",output,"/repo"),[{tool:"semgrep",rule:"js-dom-xss",severity:"WARNING",path:"a.js",line:3,message:"XSS via innerHTML",fix:"Use textContent."}]);
});
test("Gitleaks history findings keep only a short commit id",()=>{
 const output=JSON.stringify([{File:"src/a.ts",StartLine:3,RuleID:"aws-key",Commit:"0123456789abcdef0123456789abcdef01234567",Secret:"REDACTED"},{File:"src/b.ts",StartLine:1,RuleID:"x",Commit:"not a sha"}]);
 const [a,b]=parseScannerOutput("gitleaks",output,"/repo");
 assert.equal(a.commit,"0123456");assert.equal(b.commit,undefined);assert.equal(JSON.stringify([a,b]).includes("REDACTED"),false);
});
test("Gitleaks generic-api-key on a UUID identifier is dropped, a UUID under a secret name is kept",async()=>{
 const root=await mkdtemp(join(tmpdir(),"hush-gl-"));
 try{
  await writeFile(join(root,"seed.json"),'{\n "definitionKey": "id_3d30aab0-c25e-41f0-bc71-0123456789ab",\n "apiKey": "3d30aab0-c25e-41f0-bc71-0123456789ab",\n "clientKey": "sk_live_abcdef0123456789abcdef"\n}\n');
  const at=(line:number)=>({tool:"gitleaks" as const,rule:"generic-api-key",severity:"HIGH",path:"seed.json",line});
  assert.deepEqual((await dropIdentifierLeaks(root,[at(2),at(3),at(4)])).map(f=>f.line),[3,4]);
 }finally{await rm(root,{recursive:true,force:true})}
});
