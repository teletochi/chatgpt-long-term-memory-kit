// 本物のWorkers実行環境（workerd）とD1の手元版で通す
import {Miniflare} from 'miniflare';import crypto from 'node:crypto';
const mk=pw=>({modules:true,scriptPath:'worker_v1.2.6.mjs',modulesRules:[{type:'ESModule',include:['**/*.mjs']}],compatibilityDate:'2026-01-01',d1Databases:{DB:'t'},bindings:{MEMORY_PASSWORD:pw}});
const mf=new Miniflare(mk('my-own-pass-1'));const B='https://m.example.workers.dev',CG='https://chatgpt.com/connector/oauth/abc';
const go=(p,o={})=>mf.dispatchFetch(B+p,{redirect:'manual',...o});const F=o=>({method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(o).toString()});
const V='v'.repeat(50),CH=crypto.createHash('sha256').update(V).digest('base64url');
const J=async r=>({status:r.status,...await r.json()});
const c=await J(await go('/register',{method:'POST',body:JSON.stringify({redirect_uris:[CG],token_endpoint_auth_method:'none'})}));
const code=async pw=>{const r=await go('/authorize',F({response_type:'code',client_id:c.client_id,redirect_uri:CG,code_challenge:CH,code_challenge_method:'S256',state:'s',password:pw}));const l=r.headers.get('location');return l&&new URL(l).searchParams.get('code')};
const swap=async k=>J(await go('/token',F({grant_type:'authorization_code',client_id:c.client_id,code:k,code_verifier:V,redirect_uri:CG})));
const renew=async t=>J(await go('/token',F({grant_type:'refresh_token',client_id:c.client_id,refresh_token:t})));
const call=async(t,name,a={})=>{const r=await go('/mcp',{method:'POST',headers:{authorization:'Bearer '+t},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:a}})});return r.status!==200?r.status:JSON.parse((await r.json()).result.content[0].text)};
const w=[],x=[];let last;for(let i=0;i<10;i++){const k=await code('my-own-pass-1');const g=(await Promise.all(Array.from({length:8},()=>swap(k)))).filter(t=>t.access_token);w.push(g.length);const h=(await Promise.all(Array.from({length:8},()=>renew(g[0].refresh_token)))).filter(t=>t.access_token);x.push(h.length);last=h[0];}
console.log('コード8つ同時',w.join(),'更新8つ同時',x.join());
console.log('追加',JSON.stringify(await call(last.access_token,'memory_add',{title:'架空',content:'青いペンギン'})),'検索',JSON.stringify((await call(last.access_token,'memory_search',{query:'青い ペンギン'}))).slice(0,170));
const k=await code('my-own-pass-1');await mf.setOptions(mk('changed-pass-2'));console.log('変更後: 前の接続',await call(last.access_token,'memory_list'),'前のコード',(await swap(k)).error);
await mf.setOptions(mk('my-own-pass-1'));console.log('戻した後: 前の接続',await call(last.access_token,'memory_list'),'前の更新',(await renew(last.refresh_token)).error,'前のコード',(await swap(k)).error);
const n=await swap(await code('my-own-pass-1'));console.log('つなぎ直し後の記憶',JSON.stringify((await call(n.access_token,'memory_list')).total_memories));
const L=await call(n.access_token,'memory_add',{title:'長い',content:'あ'.repeat(20001)});console.log('20,001字',L.stored,L.error&&L.error.slice(0,40));
const q=await call(n.access_token,'memory_add',{title:'訂正',content:'一'});await call(n.access_token,'memory_update',{id:q.id,content:'二'});const g=await call(n.access_token,'memory_get',{id:q.id});console.log('訂正',g.title,g.memory_content,g.previous_versions.map(v=>v.content).join());
console.log('完全削除',JSON.stringify(await call(n.access_token,'memory_erase',{id:q.id,confirm:true})).slice(0,60));
const W='あいうえお'.repeat(12),lw=await call(n.access_token,'memory_add',{title:'長い言葉',content:'前'+W+'後'});for(const z of [16,17,60])console.log('検索',z+'字',JSON.stringify(await call(n.access_token,'memory_search',{query:W.slice(0,z)})).slice(0,60));
console.log('検索201字',(await call(n.access_token,'memory_search',{query:'い'.repeat(201)})).error?.slice(0,30),'8語',(await call(n.access_token,'memory_search',{query:W.slice(0,24)+' b c d e f g h'})).total_matches);
const rs=[];for(let i=0;i<6;i++)rs.push(...await Promise.all(Array.from({length:20},()=>go('/register',{method:'POST',body:JSON.stringify({redirect_uris:[CG],token_endpoint_auth_method:'none'})}).then(async r=>{await r.text();return r.status}))));console.log('登録120回: 通った',rs.filter(v=>v===201).length,'断った',rs.filter(v=>v===429).length,'前の接続',typeof await call(n.access_token,'memory_list')==='object'?'使える':'切れた');
await mf.dispose();
