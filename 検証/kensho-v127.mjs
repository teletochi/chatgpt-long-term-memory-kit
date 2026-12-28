// v1.2.7 世代判定（version_metadata timestamp方式）の模擬試験。
// 使い方: node kensho-v127.mjs <worker.jsの絶対パス>
// Cloudflareの代わりに node:sqlite を使い、版ごとに CF_VERSION_METADATA を与える。
// 実Cloudflare（Secret変更・版ID・timestamp・配信状態）はこの試験では未確認。
import {DatabaseSync} from 'node:sqlite';import crypto from 'node:crypto';import {pathToFileURL} from 'node:url';
const TARGET=process.argv[2];
const log=console.log;console.log=(...a)=>{if(a[0]==='ERROR')log(...a)};let n=0,ng=0,total=0;
const ok=(name,v,got='')=>{total++;if(!v)ng++;log((v?'○ ':'× ')+name+(got===''?'':'  → '+got));};
const load=async f=>(await import(pathToFileURL(f)+'?'+n++)).default;
const nap=()=>new Promise(r=>setTimeout(r,Math.random()*3));
function bindDb(db){const one=(sql,a=[])=>{const run=()=>{const r=db.prepare(sql).run(...a);return{success:true,meta:{changes:Number(r.changes),last_row_id:Number(r.lastInsertRowid)}}};
  return{bind:(...b)=>one(sql,b),first:async()=>{await nap();return db.prepare(sql).get(...a)??null},all:async()=>{await nap();return{results:db.prepare(sql).all(...a)}},run:async()=>{await nap();return run()},_run:run}};
  return{prepare:s=>one(s),batch:async l=>{await nap();db.exec('BEGIN');try{const r=l.map(x=>x._run());db.exec('COMMIT');return r}catch(e){db.exec('ROLLBACK');throw e}}}}
const CG='https://chatgpt.com/connector/oauth/abc_DEF-123',B='https://m.example.workers.dev';
const BASE=Date.parse('2026-12-01T00:00:00Z');
// ver: 秒オフセット。null=メタデータ欠落、'bad'=不正値、'future'=未来異常
const meta=ver=>ver===null?undefined:ver==='bad'?{id:'v-bad',timestamp:'not-a-date'}:ver==='future'?{id:'v-future',timestamp:new Date(Date.now()+7*864e5).toISOString()}:{id:'ver-'+ver,timestamp:new Date(BASE+ver*1000).toISOString()};
const site=async(pw,db,ver=100,file=TARGET)=>{db=db||new DatabaseSync(':memory:');return{w:await load(file),env:{DB:bindDb(db),MEMORY_PASSWORD:pw,CF_VERSION_METADATA:meta(ver)},db}};
const go=(s,p,o={})=>s.w.fetch(new Request(B+p,{redirect:'manual',...o}),s.env);
const F=o=>({method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(o)});
const V='v'.repeat(50),CH=crypto.createHash('sha256').update(V).digest('base64url');
const reg=async s=>{const r=await go(s,'/register',{method:'POST',body:JSON.stringify({redirect_uris:[CG],token_endpoint_auth_method:'none'})});return{status:r.status,...await r.json()}};
const getCode=async(s,cid,pw=s.env.MEMORY_PASSWORD)=>{const r=await go(s,'/authorize',F({response_type:'code',client_id:cid,redirect_uri:CG,code_challenge:CH,code_challenge_method:'S256',state:'st',password:pw}));const l=r.headers.get('location');return{status:r.status,code:l&&new URL(l).searchParams.get('code')}};
const swap=async(s,cid,code)=>{const r=await go(s,'/token',F({grant_type:'authorization_code',client_id:cid,code,code_verifier:V,redirect_uri:CG}));return{status:r.status,...await r.json()}};
const renew=async(s,cid,t)=>{const r=await go(s,'/token',F({grant_type:'refresh_token',client_id:cid,refresh_token:t}));return{status:r.status,...await r.json()}};
const rpc=async(s,tok,method,params)=>{const r=await go(s,'/mcp',{method:'POST',headers:{authorization:'Bearer '+tok},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});return r.status===200?await r.json():r.status};
const call=async(s,tok,name,args={})=>{const j=await rpc(s,tok,'tools/call',{name,arguments:args});return typeof j==='number'?j:JSON.parse(j.result.content[0].text)};
const conn=async s=>{const c=await reg(s),k=await getCode(s,c.client_id);return{cid:c.client_id,t:await swap(s,c.client_id,k.code)}};
const alive=async(s,t)=>typeof await call(s,t,'memory_list')==='object';
const ready=async s=>/準備できています/.test(await(await go(s,'/')).text());
const A='password-aaa-1',Bp='password-bbb-2',C='password-ccc-3';

log('\n【通常・回帰】');
{const s=await site(A),a=await conn(s);ok('つながる',await alive(s,a.t.access_token));
 const m=await call(s,a.t.access_token,'memory_add',{title:'目印',content:'作り話1'});
 ok('保存',m.stored===true);ok('検索',(await call(s,a.t.access_token,'memory_search',{query:'目印'})).results.length===1);
 await call(s,a.t.access_token,'memory_update',{id:m.id,content:'作り話2'});
 const g=await call(s,a.t.access_token,'memory_get',{id:m.id});
 ok('ID取得・履歴',g.memory_content==='作り話2'&&g.previous_versions[0].content==='作り話1');
 const q=await call(s,a.t.access_token,'memory_add',{title:'消す',content:'x'});
 ok('通常削除',(await call(s,a.t.access_token,'memory_delete',{id:q.id})).deleted===true);
 ok('完全削除',(await call(s,a.t.access_token,'memory_erase',{id:m.id,confirm:true})).erased===true&&(await call(s,a.t.access_token,'memory_get',{id:m.id})).error!==undefined);
 const s2=await site(A,s.db,200);ok('同じパスワードの新しい版でも接続は切れない',await alive(s2,a.t.access_token));
 ok('同じパスワードの新しい版で更新トークンも使える',!!(await renew(s2,a.cid,a.t.refresh_token)).access_token);}

log('\n【パスワード変更（新しい版）】');
{const s=await site(A,null,100),a=await conn(s);
 await call(s,a.t.access_token,'memory_add',{title:'残る',content:'保持確認'});
 const c=await reg(s),k=await getCode(s,c.client_id);
 const s2=await site(Bp,s.db,200);await go(s2,'/');
 ok('変更前の接続は切れる',!await alive(s2,a.t.access_token));
 ok('変更前の未使用コードは使えない',!(await swap(s2,c.client_id,k.code)).access_token);
 ok('変更前の更新トークンは使えない',!(await renew(s2,a.cid,a.t.refresh_token)).access_token);
 ok('古いパスワードでは許可されない',!(await getCode(s2,c.client_id,A)).code);
 const b=await conn(s2);ok('新しいパスワードでつながる',await alive(s2,b.t.access_token));
 ok('記憶は保持される',(await call(s2,b.t.access_token,'memory_search',{query:'残る'})).results.length===1);
 // 穴1: 一度も開かれていない旧版が後から到達しても締め出さない
 const old=await site(A,s.db,100);
 ok('旧版トップは準備できていない表示',!await ready(old));
 ok('旧版で古いパスワード許可はできない',!(await getCode(old,c.client_id,A)).code);
 ok('旧版で現行トークンは使えない',!await alive(old,b.t.access_token));
 ok('旧版到達後も現行接続は生きている',await alive(s2,b.t.access_token));
 ok('旧版到達後も現行更新トークンは生きている',!!(await renew(s2,b.cid,b.t.refresh_token)).access_token);}

log('\n【同時刻別ID・メタデータ異常】');
{const s=await site(A,null,100),a=await conn(s);
 const sameTs={w:await load(TARGET),env:{DB:bindDb(s.db),MEMORY_PASSWORD:Bp,CF_VERSION_METADATA:{id:'ver-other',timestamp:new Date(BASE+100*1000).toISOString()}},db:s.db};
 ok('同時刻・別ID・別パスワードは拒否',!await ready(sameTs)&&!(await getCode(sameTs,a.cid,Bp)).code);
 ok('同時刻別IDの後も現行接続は生きている',await alive(s,a.t.access_token));
 for(const [nm,ver] of [['欠落',null],['不正値','bad'],['未来異常','future']]){
   const x=await site(Bp,s.db,ver);ok('メタデータ'+nm+'は拒否',!await ready(x));}
 ok('メタデータ異常の後も現行接続は生きている',await alive(s,a.t.access_token));}

log('\n【空設定と復旧（穴3）】');
{const s=await site(A,null,100),a=await conn(s);
 const e1=await site('',s.db,200);await go(e1,'/');
 ok('空にすると接続は切れる',!await alive(e1,a.t.access_token));
 const back=await site(A,s.db,300);const b=await conn(back);
 ok('空から同じパスワード入れ直しで復旧できる',await alive(back,b.t.access_token));
 ok('復旧しても空にする前のトークンは復活しない',!await alive(back,a.t.access_token));
 const e2=await site('',s.db,400);await go(e2,'/');
 ok('2回目の空でも接続は切れる',!await alive(e2,b.t.access_token));
 const back2=await site(C,s.db,500);const d=await conn(back2);
 ok('2回目の空から別パスワードで復旧できる',await alive(back2,d.t.access_token));}

log('\n【ロールバックと復旧（穴5）】');
{const s=await site(A,null,100),a=await conn(s);
 const s2=await site(Bp,s.db,200);const b=await conn(s2);
 const rolled=await site(A,s.db,100); // 旧版へロールバック=版作成時刻は旧いまま
 ok('ロールバックした旧版では古いパスワードで入れない',!(await getCode(rolled,b.cid,A)).code);
 ok('ロールバック試行で現行接続は切れない',await alive(s2,b.t.access_token));
 const recovered=await site(Bp,s.db,300); // 安全修正済みコード+現在パスワードを新versionで再デプロイ
 ok('新version再デプロイで復旧し現行接続も維持',await alive(recovered,b.t.access_token));}

log('\n【競合・遅延到着】');
{let bad=0;for(let i=0;i<20;i++){const db=new DatabaseSync(':memory:');
  const oldS=await site(A,db,100),newS=await site(Bp,db,200);
  await Promise.all([go(oldS,'/'),go(newS,'/'),go(oldS,'/'),go(newS,'/')]);
  const b=await conn(newS);const oc=await reg(oldS);
  if(!await alive(newS,b.t.access_token)||(await getCode(oldS,oc.client_id,A)).code)bad++;}
 ok('初回競合20回: 新しい側が使え旧側は締め出せない',bad===0,bad+'回異常');}
{const s=await site(A,null,100),a=await conn(s);
 const c=await reg(s),k=await getCode(s,c.client_id);
 const s2=await site(Bp,s.db,200);const b=await conn(s2);
 ok('遅れて到着した旧コード交換は拒否',!(await swap(s,c.client_id,k.code)).access_token);
 ok('遅れて到着した旧更新トークンは拒否',!(await renew(s,a.cid,a.t.refresh_token)).access_token);
 ok('遅れて到着した旧記憶操作は拒否',!await alive(s,a.t.access_token));
 ok('遅延拒否の後も現行接続は生きている',await alive(s2,b.t.access_token));}
{let bad=0;for(let i=0;i<20;i++){const s=await site(A,null,100),a=await conn(s);
  const s2=await site(Bp,s.db,200);
  const r=await Promise.all([renew(s,a.cid,a.t.refresh_token),go(s2,'/'),go(s,'/')]);
  const b=await conn(s2);
  if(!await alive(s2,b.t.access_token))bad++;
  if(r[0].access_token&&await alive(s2,r[0].access_token))bad++;}
 ok('変更と同時アクセス20回: 旧接続は残らず新接続は生きる',bad===0,bad+'回異常');}

log('\n【旧コード経由（穴4・表名変更の限界）】');
{const s=await site(A,null,100),a=await conn(s);
 await call(s,a.t.access_token,'memory_add',{title:'秘密',content:'旧コード到達確認'});
 const tables=s.db.prepare("select name from sqlite_master where type='table'").all().map(r=>r.name);
 ok('新表名が使われ旧認証表はない',tables.includes('auth_generations_v2')&&tables.includes('oauth_tokens_v2')&&!tables.includes('generations')&&!tables.includes('oauth_tokens'));
 // v1.2.6コード（旧currentGen・旧表名）が同じD1に到達した場合の実測。
 // ここで読めること自体が「Version URL無効化等の到達経路閉鎖が必須」の証拠。
 const old126=await site(A,s.db,100,new URL('../../../v126-revised/v1.2.6/src/worker.js',import.meta.url).pathname);
 const oc=await conn(old126);
 const read=oc.t.access_token?await call(old126,oc.t.access_token,'memory_search',{query:'秘密'}):null;
 ok('旧コード到達時は記憶が読める（コードだけでは防げず運用閉鎖必須の証拠）',!!read&&read.results.length===1);}

log('\n'+(ng?'× 不一致 '+ng+'件 / '+total+'件':'○ すべて期待どおり '+total+'件'));
process.exit(ng?1:0);
