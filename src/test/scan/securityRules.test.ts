import assert from "node:assert/strict";
import {test} from "node:test";
import {scanSecurity} from "../../scan/securityRules";
test("detects insecure TLS and weak crypto",()=>{
 const found=scanSecurity("app.ts","const opts = {rejectUnauthorized: false};\ncreateHash('md5')");
 assert.deepEqual(found.map(x=>x.line),[1,2]);
});
test("detects Java deserialization",()=>{
 assert.equal(scanSecurity("Demo.java","ObjectInputStream input = new ObjectInputStream(socket.getInputStream());").length,1);
});
test("does not claim vulnerabilities in comments or unsupported files",()=>{
 assert.deepEqual(scanSecurity("Demo.java","// Runtime.getRuntime().exec(command)"),[]);
 assert.deepEqual(scanSecurity("notes.txt","rejectUnauthorized: false"),[]);
});
test("covers Go, C#, PHP and Python indicators without flagging safe forms",()=>{
 assert.equal(scanSecurity("main.go","tls.Config{InsecureSkipVerify: true}")[0].rule,"TLS certificate validation disabled");
 assert.equal(scanSecurity("Api.cs","handler.ServerCertificateValidationCallback = (m, c, ch, e) => true;")[0].rule,"TLS certificate validation disabled");
 assert.equal(scanSecurity("job.py","data = pickle.loads(blob)")[0].rule,"Unsafe Python deserialization");
 assert.equal(scanSecurity("job.py","yaml.load(text, Loader=yaml.SafeLoader)").length,0);
 assert.equal(scanSecurity("app.js","eval(userInput)")[0].rule,"Unsafe dynamic code evaluation");
 assert.equal(scanSecurity("app.js","eval('1+1')").length,0);
});
test("flags weak Java ciphers, key generators and insecure random but not AES/GCM or SecureRandom",()=>{
 const java=["Cipher c = Cipher.getInstance(\"DES/CBC/PKCS5Padding\");","Cipher e = Cipher.getInstance(\"AES/ECB/PKCS5Padding\");","SecretKey k = KeyGenerator.getInstance(\"DES\").generateKey();","MessageDigest md = MessageDigest.getInstance(\"SHA1\", \"SUN\");","double r = new java.util.Random().nextDouble();","Cipher g = Cipher.getInstance(\"AES/GCM/NoPadding\");","SecureRandom s = new SecureRandom();"].join("\n");
 assert.deepEqual(scanSecurity("Crypto.java",java).map(x=>x.line),[1,2,3,4,5]);
});
test("flags weak Python hashes, insecure random for tokens and cookies without secure",()=>{
 const py=["h = hashlib.new('md5')","h = hashlib.new('sha256')","h = hashlib.new('sha1', usedforsecurity=False)","token = random.getrandbits(64)","token = random.SystemRandom().random()","token = secrets.token_hex()",
  "resp.set_cookie('session', token,","    httponly=True,","    secure=False)","resp.set_cookie('session', token,","    secure=True)"].join("\n");
 assert.deepEqual(scanSecurity("app.py",py).map(x=>[x.line,x.rule]),[[1,"Weak cryptographic hash"],[4,"Insecure random number generator"],[7,"Insecure cookie"]]);
});
test("detects XXE, sanitizer bypass and vm misuse in JS/TS",()=>{
 const found=scanSecurity("x.ts","libxml.parseXml(data, {noent: true})\nthis.sanitizer.bypassSecurityTrustHtml(html)\nthis.sanitizer.bypassSecurityTrustHtml('<b>x</b>')\nvm.runInContext(code, ctx)");
 assert.deepEqual(found.map(x=>[x.line,x.rule]),[[1,"XML external entities enabled"],[2,"Angular sanitizer bypass"],[4,"Node vm is not a sandbox"]]);
});
test("detects Go, C#, PHP and Ruby weaknesses",()=>{
 assert.equal(scanSecurity("a.go","q := fmt.Sprintf(\"SELECT * FROM t WHERE id = %s\", id)")[0]?.rule,"SQL string concatenation");
 assert.equal(scanSecurity("a.cs","var f = new BinaryFormatter();")[0]?.rule,"Unsafe .NET deserialization");
 assert.equal(scanSecurity("a.php","extract($_GET);")[0]?.rule,"PHP variable overwrite");
 assert.equal(scanSecurity("a.rb","skip_before_action :verify_authenticity_token")[0]?.rule,"CSRF protection disabled");
});
test("C# SQL concatenation of constants or continued literals is not flagged",()=>{
 assert.deepEqual(scanSecurity("a.cs","cmd.CommandText = \"INSERT INTO \" + ROLE_TB_NAME + \" VALUES ($a)\";\ncmd.CommandText = \"SELECT a,\" +"),[]);
 assert.equal(scanSecurity("a.cs","cmd.CommandText = \"SELECT * FROM t WHERE n = '\" + name + \"'\";").length,1);
});
test("iOS: Swift, Objective-C and Info.plist rules fire on the bug and stay quiet on the safe twin",()=>{
 const rules=(path:string,code:string)=>scanSecurity(path,code).map(i=>i.rule);
 assert.deepEqual(rules("A.swift",'completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))'),["TLS certificate validation disabled"]);
 assert.deepEqual(rules("A.swift",'guard let t = challenge.protectionSpace.serverTrust, SecTrustEvaluateWithError(t, nil) else { return }\ncompletionHandler(.useCredential, URLCredential(trust: t))'),[]);
 assert.deepEqual(rules("A.swift",'final class PinnedSession: NSObject {\ncompletionHandler(.useCredential, URLCredential(trust: trust))'),["TLS certificate validation disabled"]);
 assert.deepEqual(rules("A.swift",'UserDefaults.standard.set(token, forKey: "authToken")\nUserDefaults.standard.set(theme, forKey: "theme")'),["Sensitive data in UserDefaults"]);
 assert.deepEqual(rules("A.swift",'sqlite3_exec(db, "SELECT * FROM users WHERE name = \'\\(name)\'", nil, nil, nil)\nsqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &s, nil)\nprint("SELECT count \\(id)")'),["SQL string concatenation"]);
 assert.deepEqual(rules("A.swift",'let d = CC_MD5(p, n, &digest) // password'),["Weak cryptographic hash"]);
 assert.deepEqual(rules("A.swift",'let d = CC_MD5(p, n, &digest) // cache key'),[]);
 assert.deepEqual(rules("A.swift",'web.evaluateJavaScript("showName(\'\\(name)\')")\nweb.evaluateJavaScript("reload()")'),["JavaScript injection in web view"]);
 assert.deepEqual(rules("A.swift",'NSKeyedUnarchiver.unarchiveObject(with: data)\ntry NSKeyedUnarchiver.unarchivedObject(ofClass: NSDictionary.self, from: data)'),["Insecure deserialization"]);
 assert.deepEqual(rules("A.swift",'[kSecAttrAccessible: kSecAttrAccessibleAlways]\n[kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]'),["Keychain item readable while locked"]);
 assert.deepEqual(rules("A.m",'NSString *q = [NSString stringWithFormat:@"SELECT * FROM users WHERE name = \'%@\'", name];\n[db executeQuery:@"SELECT * FROM users WHERE name = ?", name];'),["SQL string concatenation"]);
 assert.deepEqual(rules("A.m",'[[NSUserDefaults standardUserDefaults] setObject:password forKey:@"password"];'),["Sensitive data in UserDefaults"]);
 assert.deepEqual(rules("A.m",'CCCrypt(kCCEncrypt, kCCAlgorithmDES, 0, k, 8, NULL, d, l, o, ol, &m);\nCCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, k, 32, iv, d, l, o, ol, &m);'),["Weak encryption algorithm"]);
 assert.deepEqual(rules("A.m",'done(NSURLSessionAuthChallengeUseCredential, [NSURLCredential credentialForTrust:c.protectionSpace.serverTrust]);'),["TLS certificate validation disabled"]);
 assert.deepEqual(rules("Info.plist","<key>NSAllowsArbitraryLoads</key>\n<true/>"),["App Transport Security disabled"]);
 assert.deepEqual(rules("Info.plist","<key>NSAllowsArbitraryLoads</key>\n<false/>"),[]);
});
