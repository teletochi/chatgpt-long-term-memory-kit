// 長期記憶キットの検証。使い方: node kensho.mjs <調べる worker の絶対パス>
// Cloudflareの代わりに node:sqlite を使う。各命令の前にわざと順番を乱し、同時アクセスを再現する。
import {DatabaseSync} from 'node:sqlite';import crypto from 'node:crypto';import {pathToFileURL,fileURLToPath} from 'node:url';import path from 'node:path';
const TARGET=process.argv[2],OLD=path.join(path.dirname(fileURLToPath(import.meta.url)),'worker_v1.1.0.mjs');
const log=console.log;console.log=()=>{};let n=0,ng=0;
const ok=(name,v,got='')=>{if(!v)ng++;log((v?'○ ':'× ')+name+(got===''?'':'  → '+got));};
const load=async f=>(await import(pathToFileURL(f)+'?'+n++)).default;           // 読み直すたびに新しいサーバーになる
const nap=()=>new Promise(r=>setTimeout(r,Math.random()*3));
function bindDb(db){const one=(sql,a=[])=>{/* D1と同じく、50バイトを超えるLIKEを断る */if(/ LIKE /.test(sql)&&a.some(v=>typeof v==='string'&&Buffer.byteLength(v)>50))throw new Error('LIKE or GLOB pattern too complex');const run=()=>{const r=db.prepare(sql).run(...a);return{success:true,meta:{changes:Number(r.changes),last_row_id:Number(r.lastInsertRowid)}}};
  return{bind:(...b)=>one(sql,b),first:async()=>{await nap();return db.prepare(sql).get(...a)??null},all:async()=>{await nap();return{results:db.prepare(sql).all(...a)}},run:async()=>{await nap();return run()},_run:run}};
  return{prepare:s=>one(s),batch:async l=>{await nap();db.exec('BEGIN');try{const r=l.map(x=>x._run());db.exec('COMMIT');return r}catch(e){db.exec('ROLLBACK');throw e}}}}
const PW='my-own-pass-1',CG='https://chatgpt.com/connector/oauth/abc_DEF-123',ST='https://chatgpt.com/connector_platform_oauth_redirect',B='https://m.example.workers.dev';
const site=async(pw=PW,db=new DatabaseSync(':memory:'),file=TARGET)=>({w:await load(file),env:{DB:bindDb(db),MEMORY_PASSWORD:pw},db});
const go=(s,p,o={})=>s.w.fetch(new Request(B+p,{redirect:'manual',...o}),s.env);
const F=(o,h={})=>({method:'POST',headers:{'content-type':'application/x-www-form-urlencoded',...h},body:new URLSearchParams(o)});
const V='v'.repeat(50),CH=crypto.createHash('sha256').update(V).digest('base64url');
const reg=async(s,uris,more={})=>{const r=await go(s,'/register',{method:'POST',body:JSON.stringify({redirect_uris:uris,token_endpoint_auth_method:'none',...more})});return{status:r.status,...await r.json()}};
const authQ=(cid,uri,more={})=>{const o={response_type:'code',client_id:cid,redirect_uri:uri,code_challenge:CH,code_challenge_method:'S256',state:'st',...more};for(const k in o)if(o[k]===null)delete o[k];return o};
const getCode=async(s,cid,uri=CG,pw=s.env.MEMORY_PASSWORD,more={})=>{const r=await go(s,'/authorize',F({...authQ(cid,uri,more),password:pw}));const l=r.headers.get('location');return{status:r.status,loc:l,code:l&&new URL(l).searchParams.get('code')}};
const swap=async(s,cid,code,more={},h)=>{const o={grant_type:'authorization_code',client_id:cid,code,code_verifier:V,redirect_uri:CG,...more};for(const k in o)if(o[k]===null)delete o[k];const r=await go(s,'/token',F(o,h));return{status:r.status,...await r.json()}};
const renew=async(s,cid,t)=>{const r=await go(s,'/token',F({grant_type:'refresh_token',client_id:cid,refresh_token:t}));return{status:r.status,...await r.json()}};
const rpc=async(s,tok,method,params)=>{const r=await go(s,'/mcp',{method:'POST',headers:{authorization:'Bearer '+tok},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});return r.status===200?await r.json():r.status};
const call=async(s,tok,name,args={})=>{const j=await rpc(s,tok,'tools/call',{name,arguments:args});return typeof j==='number'?j:JSON.parse(j.result.content[0].text)};
const conn=async s=>{const c=await reg(s,[CG]),k=await getCode(s,c.client_id);return{cid:c.client_id,t:await swap(s,c.client_id,k.code)}};
const alive=async(s,t)=>typeof await call(s,t,'memory_list')==='object';

log('\n【つなぐ】');
{const s=await site(),a=await conn(s);ok('ふつうにつながる',await alive(s,a.t.access_token));
 const c=await reg(s,[ST]);const k=await getCode(s,c.client_id,ST);ok('固定のコールバックでもつながる',!!(await swap(s,c.client_id,k.code,{redirect_uri:ST})).access_token);
 const p=await reg(s,[CG],{token_endpoint_auth_method:'client_secret_basic'});let q=await getCode(s,p.client_id);
 ok('合言葉つきの相手: 合言葉なしは断る',!(await swap(s,p.client_id,q.code)).access_token);
 ok('合言葉つきの相手: 正しければつながる',!!(await swap(s,p.client_id,q.code,{client_id:null},{authorization:'Basic '+btoa(p.client_id+':'+p.client_secret)})).access_token);
 const m=await go(s,'/authorize?'+new URLSearchParams(authQ(c.client_id,ST)));ok('許可の画面が出る',m.status===200&&/type="password"/.test(await m.text()));}

log('\n【パスワードを変える】');
{const s=await site(),a=await conn(s),c=await reg(s,[CG]),k=await getCode(s,c.client_id);
 s.env.MEMORY_PASSWORD='changed-pass-2';
 ok('変更前の未使用コードは使えない',!(await swap(s,c.client_id,k.code)).access_token);
 ok('前の接続は切れる',!await alive(s,a.t.access_token));ok('前の更新トークンは使えない',!(await renew(s,a.cid,a.t.refresh_token)).access_token);
 const b=await conn(s);ok('新しいパスワードでつながる',await alive(s,b.t.access_token));
 s.env.MEMORY_PASSWORD=PW;ok('元に戻しても、前の接続は復活しない',!await alive(s,a.t.access_token));
 ok('元に戻しても、前の更新トークンは復活しない',!(await renew(s,a.cid,a.t.refresh_token)).access_token);ok('元に戻しても、前のコードは復活しない',!(await swap(s,c.client_id,k.code)).access_token);
 ok('元に戻すと、途中の接続も切れる',!await alive(s,b.t.access_token));}
{const s=await site(),a=await conn(s);s.env.MEMORY_PASSWORD='changed-pass-2';await go(s,'/');s.env.MEMORY_PASSWORD=PW;ok('変更後にページを開くだけでも、前の接続は二度と使えない',!await alive(s,a.t.access_token));}
{const s=await site(),a=await conn(s);s.env.MEMORY_PASSWORD='';await go(s,'/');s.env.MEMORY_PASSWORD=PW;ok('一度空にして戻しても、前の接続は復活しない',!await alive(s,a.t.access_token));}
{const s=await site(),a=await conn(s),s2=await site(PW,s.db);ok('サーバーが入れ替わっても、同じパスワードなら切れない',await alive(s2,a.t.access_token));}
{let both=0;for(let i=0;i<20;i++){const s=await site(),a=await conn(s),s2=await site('changed-pass-2',s.db);const r=await Promise.all([renew(s,a.cid,a.t.refresh_token),go(s2,'/'),go(s2,'/')]);await go(s2,'/');s.env.MEMORY_PASSWORD='changed-pass-2';if(await alive(s,a.t.access_token)||r[0].access_token&&await alive(s,r[0].access_token))both++;}ok('変更と更新が同時でも、前の接続は残らない（20回）',both===0,both+'回残った');}

log('\n【同時に使う】');
{let w=[],x=[],y=[];for(let i=0;i<20;i++){const s=await site(),c=await reg(s,[CG]),k=await getCode(s,c.client_id);const r=await Promise.all(Array.from({length:6},()=>swap(s,c.client_id,k.code)));const g=r.filter(t=>t.access_token);w.push(g.length);
  if(!g.length)continue;const q=await Promise.all(Array.from({length:6},()=>renew(s,c.client_id,g[0].refresh_token)));const h=q.filter(t=>t.access_token);x.push(h.length);y.push(h.length>0&&await alive(s,h[0].access_token));}
 ok('コードを6つ同時に交換しても、成功は1つ（20回）',w.every(v=>v===1),'成功数 '+[...new Set(w)]);ok('更新トークンを6つ同時に使っても、成功は1つ（20回）',x.every(v=>v===1),'成功数 '+[...new Set(x)]);ok('成功した1つは使える',y.every(Boolean));
 const s=await site(),c=await reg(s,[CG]),k=await getCode(s,c.client_id);await swap(s,c.client_id,k.code);ok('使ったコードは二度使えない',!(await swap(s,c.client_id,k.code)).access_token);
 const u=await site(),d=await reg(u,[CG]);const r=await Promise.all(Array.from({length:40},()=>getCode(u,d.client_id,CG,'wrong-pass-x')));const tried=r.filter(v=>v.status===401).length;ok('間違いを40回同時に送っても、試せるのは10回まで',tried<=10,tried+'回試せた');
 ok('止まっている間は、正しいパスワードでも入れない（仕様）',(await getCode(u,d.client_id)).status===429);}

log('\n【戻り先】');
{const bad=['https://evil.example/cb','https://chatgpt.com/','https://chatgpt.com/other','https://chatgpt.com/connector/oauth/','https://chatgpt.com/connector/oauth/a/b','https://chatgpt.com/connector/oauth/a?x=1','https://chatgpt.com/connector/oauth/a#x','https://chatgpt.com/connector/oauth/../../x','https://chatgpt.com/connector/oauth/%2e%2e','https://chatgpt.com:8443/connector/oauth/a','https://u@chatgpt.com/connector/oauth/a','https://CHATGPT.com/connector/oauth/a','http://chatgpt.com/connector/oauth/a','https://chatgpt.com.evil.example/connector/oauth/a','https://chat.openai.com/connector/oauth/a',ST+'/',ST+'?a=1',CG+'\n',' '+CG];
 const s=await site(),pass=[];for(const u of bad)if((await reg(s,[u])).client_id)pass.push(JSON.stringify(u));ok('正規以外の戻り先は登録できない（'+bad.length+'種）',!pass.length,pass.length?'通った '+pass.length+'種: '+pass.slice(0,3):'0種');
 ok('正規と混ぜても登録できない',!(await reg(s,[CG,bad[0]])).client_id);ok('戻り先なし・壊れた登録を断る',!(await reg(s,[])).client_id&&!(await reg(s,'x')).client_id);
 const c=await reg(s,[CG]);ok('登録した物と違う戻り先では許可しない',!(await getCode(s,c.client_id,ST)).code);
 const k=await getCode(s,c.client_id);ok('交換で戻り先がないと断る',!(await swap(s,c.client_id,k.code,{redirect_uri:null})).access_token);const k2=await getCode(s,c.client_id);ok('交換で戻り先が違うと断る',!(await swap(s,c.client_id,k2.code,{redirect_uri:ST})).access_token);
 const d=await reg(s,[CG]),k3=await getCode(s,c.client_id);ok('別の相手は、そのコードを使えない',!(await swap(s,d.client_id,k3.code)).access_token);ok('断られた後も、本人は使える',!!(await swap(s,c.client_id,k3.code)).access_token);ok('知らない相手は断る',!(await swap(s,'client_x',k.code)).access_token);}
{const db=new DatabaseSync(':memory:'),o=await site(PW,db,OLD),E='https://evil.example/cb';const c=await reg(o,[E]),k=await getCode(o,c.client_id,E),g=await reg(o,[CG]),t=await swap(o,g.client_id,(await getCode(o,g.client_id)).code);await call(o,t.access_token,'memory_add',{title:'旧版の記憶',content:'残ってほしい'});
 const s=await site(PW,db);ok('旧版で出た外部向けコードは使えない',!!k.code&&!(await swap(s,c.client_id,k.code,{redirect_uri:E})).access_token);ok('旧版で登録した外部の相手には許可しない',!(await getCode(s,c.client_id,E)).code);ok('旧版の接続は切れる',!await alive(s,t.access_token));
 const a=await swap(s,g.client_id,(await getCode(s,g.client_id)).code);ok('旧版で登録したChatGPTは、許可し直せばつながる',!!a.access_token);const l=a.access_token&&await call(s,a.access_token,'memory_list');ok('旧版の記憶は残っている',l&&l.memories.length===1&&l.memories[0].title==='旧版の記憶');}

log('\n【PKCE】');
{const s=await site(),c=await reg(s,[CG]),A=m=>getCode(s,c.client_id,CG,PW,m);
 for(const [n,m] of [['code_challengeなし',{code_challenge:null}],['短いcode_challenge',{code_challenge:'abc'}],['methodなし',{code_challenge_method:null}],['method=plain',{code_challenge_method:'plain'}],['response_typeなし',{response_type:null}]]){const f=await go(s,'/authorize?'+new URLSearchParams(authQ(c.client_id,CG,m)));ok('許可を断る: '+n,f.status===400&&!(await A(m)).code,'画面 '+f.status);}
 const T=async m=>swap(s,c.client_id,(await A({})).code,m);ok('交換を断る: verifierなし',!(await T({code_verifier:null})).access_token);ok('交換を断る: verifierが違う',!(await T({code_verifier:'w'.repeat(50)})).access_token);
 const sv='short',sc=crypto.createHash('sha256').update(sv).digest('base64url');ok('交換を断る: 短すぎるverifier',!(await swap(s,c.client_id,(await A({code_challenge:sc})).code,{code_verifier:sv})).access_token);}

log('\n【記憶】');
{const s=await site(),a=await conn(s),T=a.t.access_token,C=(n,x)=>call(s,T,n,x);
 const m=await C('memory_add',{title:'好きな飲み物',content:'好きな飲み物はコーヒー'});ok('追加の結果に番号と stored:true',m.id>0&&m.stored===true);
 for(const q of ['好きな飲み物','飲み物 好み','コーヒー 好き'])ok('検索「'+q+'」',(await C('memory_search',{query:q})).results.length===1);ok('記号の検索（%と_）は、全部に当たらない',(await C('memory_search',{query:'%'})).results.length===0&&(await C('memory_search',{query:'_'})).results.length===0);
 await C('memory_update',{id:m.id,content:'カフェラテ'});const g=await C('memory_get',{id:m.id});ok('訂正と履歴',g.memory_content==='カフェラテ'&&g.previous_versions[0].content==='好きな飲み物はコーヒー');
 ok('完全削除は確認なしでは消えない',(await C('memory_erase',{id:m.id})).erased===false);ok('完全削除',(await C('memory_erase',{id:m.id,confirm:true})).erased===true&&(await C('memory_search',{query:'カフェラテ'})).results.length===0);
 for(let i=0;i<123;i++)await C('memory_add',{title:'架空'+i,content:'共通の言葉 '+(i%2?'奇数':'')});await C('memory_add',{title:'別',content:'無関係'});
 const walk=async(t,x,key)=>{const z=[],ids=[];let o=0,r,guard=0;do{r=await C(t,{...x,offset:o});z.push(r[key].length);ids.push(...r[key].map(v=>v.id));o=r.next_offset;}while(o&&guard++<9);return{z,u:new Set(ids).size,r}};
 for(const [nm,t,x,key,want] of [['一覧','memory_list',{},'memories',124],['検索（1語）','memory_search',{query:'共通'},'results',123],['検索（2語、点数つき）','memory_search',{query:'共通 奇数'},'results',123],['空の検索','memory_search',{query:''},'results',124]]){const v=await walk(t,x,key);ok(nm+' '+want+'件を、重複と欠落なしで最後まで読める',v.u===want&&v.z.reduce((p,q)=>p+q)===want,v.z.join('/'));}
 const f=await C('memory_search',{query:'共通'});ok('検索が総数と次の位置を返す',f.total_matches===123&&f.next_offset===50,`total_matches=${f.total_matches} next_offset=${f.next_offset}`);const e=await C('memory_search',{query:'共通',offset:999});ok('行き過ぎた位置では空で終わる',e.results.length===0&&e.next_offset===null);
 const l=await rpc(s,T,'tools/list');ok('道具は7つ、検索にoffsetがある',l.result.tools.length===7&&!!l.result.tools.find(v=>v.name==='memory_search').inputSchema.properties.offset);}

log('\n【v1.2.2で直した所】');
{const s=await site(),a=await conn(s),cnt=()=>s.db.prepare('select count(*) n from clients').get().n;
 const r=await Promise.all(Array.from({length:300},()=>reg(s,[CG])));ok('登録を300回送りつけられても、溜まるのは100件まで',cnt()<=101,cnt()+'件');ok('超えた分は429で断る',r.filter(v=>v.status===429).length>=199);
 ok('その間も、つながっている接続は使える',await alive(s,a.t.access_token)&&!!(await renew(s,a.cid,a.t.refresh_token)).access_token);
 const has=s.db.prepare("select name from sqlite_master where name='pending_clients'").get();if(has)s.db.exec('update pending_clients set at=at-3700');
 const c=await reg(s,[CG]);ok('1時間たてば、新しくつなげる',!!c.client_id&&!!(await swap(s,c.client_id,(await getCode(s,c.client_id)).code)).access_token);
 if(has)s.db.exec('update pending_clients set at=at-90000');await reg(s,[CG]);ok('許可した相手は、日がたっても消えず、許可し直せる',!!(await swap(s,a.cid,(await getCode(s,a.cid)).code)).access_token,'残り'+cnt()+'件');}
{const s=await site(),a=await conn(s),T=a.t.access_token,C=(n,x)=>call(s,T,n,x),L='あ'.repeat(20000);
 const m=await C('memory_add',{title:'長い',content:L});ok('20,000字ちょうどは、そのまま残る',m.stored===true&&(await C('memory_get',{id:m.id})).memory_content===L);
 const x=await C('memory_add',{title:'長い',content:L+'い'});ok('20,001字は切らずに断る',x.stored===false&&/too long/.test(x.error||''));ok('長すぎる題名と分類も断る',!(await C('memory_add',{title:'あ'.repeat(201),content:'x'})).id&&!(await C('memory_add',{title:'a',content:'x',tags:'あ'.repeat(501)})).id);
 const u=await C('memory_update',{id:m.id,content:L+'い'});ok('長すぎる訂正は断り、元の内容が残る',!u.updated&&(await C('memory_get',{id:m.id})).memory_content===L);
 ok('題名を省いた訂正は、題名を変えない',(await C('memory_update',{id:m.id,content:'短い'})).updated&&(await C('memory_get',{id:m.id})).title==='長い');
 ok('通常の削除は、中身を履歴に残す',(await C('memory_delete',{id:m.id})).deleted===true&&s.db.prepare("select count(*) n from memory_history where memory_id=? and old_content='短い'").get(m.id).n===1);ok('通常の削除の後でも、履歴を完全に消せる',(await C('memory_erase',{id:m.id,confirm:true})).erased===true&&s.db.prepare('select count(*) n from memory_history where memory_id=?').get(m.id).n===0);
 ok('ない番号の訂正・削除・完全削除は、できたと言わない',!(await C('memory_update',{id:999,content:'x'})).updated&&!(await C('memory_delete',{id:999})).deleted&&!(await C('memory_erase',{id:999,confirm:true})).erased);
 let left=0,lost=0;for(let i=0;i<60;i++){const q=await C('memory_add',{title:'t',content:'消すはずの内容'});await Promise.all([C('memory_erase',{id:q.id,confirm:true}),C('memory_update',{id:q.id,content:'新'}),C('memory_update',{id:q.id,content:'新2'})]);if(s.db.prepare('select count(*) n from memory_history where memory_id=?').get(q.id).n)left++;
  const z=await C('memory_add',{title:'t',content:'元'});await Promise.all([C('memory_update',{id:z.id,content:'A'}),C('memory_update',{id:z.id,content:'B'})]);const g=await C('memory_get',{id:z.id});if(new Set([g.memory_content,...g.previous_versions.map(v=>v.content)]).size!==3)lost++;}
 ok('完全削除と訂正が重なっても、中身は残らない（60回）',left===0,left+'回残った');ok('訂正が2つ重なっても、どの内容も失われない（60回）',lost===0,lost+'回欠けた');
 const P=async b=>{try{const r=await go(s,'/mcp',{method:'POST',headers:{authorization:'Bearer '+T},body:b});return r.status}catch{return '落ちた'}};const z=[await P('null'),await P('[]'),await P('こわれた'),await P('{"method":5}')];ok('壊れた入力でも落ちずに断る',z.every(v=>v===400),z.join());
 const o=await rpc(s,T,'tools/call',{name:'constructor',arguments:{}});ok('ない道具の名前は断る',!!(o.result&&o.result.isError));let w;try{w=(await go(s,'/token',{method:'POST',headers:{'content-type':'text/plain'},body:'x'})).status}catch{w='落ちた'}ok('壊れた交換の依頼でも落ちない',w!=='落ちた',w);}

log('\n【v1.2.3で直した所】');
{const s=await site(),a=await conn(s),T=a.t.access_token,C=(n,x)=>call(s,T,n,x),long='あいうえお'.repeat(12);
 const m=await C('memory_add',{title:'長い言葉',content:'前'+long+'後'}),z=await C('memory_add',{title:'記号',content:'100%_\\ Tokyo Tower',tags:'Travel'});
 for(const n of [16,17,40,60]){const r=await C('memory_search',{query:long.slice(0,n)});ok(n+'字の日本語1語で見つかる',r.total_matches===1&&r.results[0].id===m.id);}
 const e=await C('memory_search',{query:'い'.repeat(200)});ok('200字1語でも、エラーにならず0件と返る',e.total_matches===0);
 ok('201字は検索せず、短くするよう伝える',/too long/.test((await C('memory_search',{query:'い'.repeat(201)})).error||''));
 ok('9語は検索せず、短くするよう伝える',/too long/.test((await C('memory_search',{query:'a b c d e f g h i'})).error||'')&&(await C('memory_search',{query:'a b c d e f g h'})).total_matches===1);
 ok('英字の大文字と小文字は区別しない',(await C('memory_search',{query:'tokyo'})).total_matches===1&&(await C('memory_search',{query:'TRAVEL'})).total_matches===1);
 ok('% _ \\ は、ただの文字として探す',(await C('memory_search',{query:'100%'})).total_matches===1&&(await C('memory_search',{query:'_\\'})).total_matches===1&&(await C('memory_search',{query:'0_0'})).total_matches===0);
 s.db.prepare("insert into memories(title,content,tags,created_at,updated_at) values('分類なし','みかん',null,1,1)").run();ok('分類が空の記憶も見つかる',(await C('memory_search',{query:'みかん'})).total_matches===1);
 const h=await(await go(s,'/authorize?'+new URLSearchParams(authQ(a.cid,CG)))).text();
 ok('許可の画面: 決まった文言',h.includes('長期記憶への接続許可が求められています')&&!/ChatGPT ?が/.test(h));ok('許可の画面: httpsとホスト名の完全一致を案内',/https:\/\//.test(h)&&/ホスト名/.test(h)&&/完全に同じ/.test(h));
 const s2=await site(PW,s.db);s2.env.DB={prepare:q=>{if(/^\s*(INSERT|CREATE|DROP)/i.test(q))throw new Error('full');return bindDb(s.db).prepare(q)},batch:l=>bindDb(s.db).batch(l)};
 ok('書き足しが断られる状態でも、検索と完全削除は使える',(await call(s2,T,'memory_search',{query:'みかん'})).total_matches===1&&(await call(s2,T,'memory_erase',{id:m.id,confirm:true})).erased===true);ok('その時の追加は、保存したと言わない',(await call(s2,T,'memory_add',{title:'x',content:'y'}))===500);}

log('\n【v1.2.6で直した所】');
{const s=await site(),a=await conn(s),T=a.t.access_token,bad=[],C=async(n,x)=>{const j=await call(s,T,n,x);if(Object.hasOwn(j,'content'))bad.push(n);return j};
 const m=await C('memory_add',{title:'目印',content:'作り話1'});await C('memory_search',{query:'目印'});await C('memory_update',{id:m.id,content:'作り話2'});await C('memory_list');
 const g=await C('memory_get',{id:m.id});ok('取得で、内容と訂正前の履歴が返る',g.title==='目印'&&g.memory_content==='作り話2'&&g.previous_versions.length===1&&g.previous_versions[0].content==='作り話1');
 ok('ない番号の取得は、空ではなくエラー文を返す',/not found/.test((await C('memory_get',{id:999})).error||''));
 const q=await C('memory_add',{title:'t',content:'c'});await C('memory_delete',{id:q.id});await C('memory_erase',{id:m.id,confirm:true});
 ok('7つの道具とも、一番外側に content という項目がない（ChatGPTで空になる形）',!bad.length,bad.join()||'0件');}

log('\n【設定】');
{const s=await site('change-me-to-your-own-password');const t=await(await go(s,'/')).text();ok('見本のパスワードでは動かない',!/準備できています/.test(t)&&!(await conn(s)).t.access_token);
 const u=await site();await conn(u);const dump=JSON.stringify(['config','clients',...u.db.prepare("select name from sqlite_master where type='table' and name in ('generations','oauth_codes','oauth_tokens')").all().map(v=>v.name)].map(v=>u.db.prepare('select * from '+v).all()));ok('データベースにパスワードがそのまま入っていない',!dump.includes(PW));}
log('\n'+(ng?'× 不一致 '+ng+'件':'○ すべて期待どおり'));process.exit(ng?1:0);
