import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import Survey from '../server/engine.cjs';
import spec from '../questions-production.json' with {type:'json'};
import worker from '../dist/server/index.js';

const now = () => Math.floor(Date.now()/1000);
const url = 'https://survey.test';
const dir = new URL('../dist/drizzle/', import.meta.url);
const owner = 1000000000111, guest = 2000000000222;
function fixtures(t) {
  const sql = new DatabaseSync(':memory:');
  t.after(() => sql.close());
  for(const name of readdirSync(dir).filter(n=>n.endsWith('.sql')).sort()) sql.exec(readFileSync(new URL(name,dir),'utf8'));
  const all = (q,...v)=>sql.prepare(q).all(...v);
  const DB = {
    prepare(q) {
      return {bind(...v) {return {
        all(){return {results:all(q,...v),success:true,meta:{changes:all('select changes() n')[0].n}}}
      }}};
    },
    batch(stmts) {
      sql.exec('BEGIN');
      try {const result=stmts.map(stmt=>stmt.all()); sql.exec('COMMIT');return result}
      catch(e){sql.exec('ROLLBACK');throw e}
    }
  };
  const secret=()=>randomBytes(32).toString('hex');
  const env = {BOT_TOKEN:secret(), WEBHOOK_SECRET:secret(), DATA_SECRET:secret(),
               ADMIN_ID:String(owner), PUBLIC_URL:url, DB, ACCESS_MODE:"public", OPERATOR_LABEL:"Тест", OPERATOR_CONTACT:"test@example.com"};
  const calls = [];
  t.mock.method(globalThis,'fetch',async (_url,{body})=>{
    if(body instanceof FormData) calls.push({to:body.get('chat_id'),file:body.get('document').name,data:await body.get('document').text()});
    else calls.push(JSON.parse(body));
    return Response.json({ok:true});
  });
  const auth = (id=guest,date=now(),key=env.BOT_TOKEN) => {
    const params=new URLSearchParams({signature:'included',user:JSON.stringify({id,first_name:'Не сохранять 😺'}),auth_date:String(date),query_id:'qh+%-'});
    const secret=createHmac('sha256','WebAppData').update(key).digest();
    const text=Array.from(params,([k,v])=>k+'='+v).sort().join('\n');
    params.set('hash',createHmac('sha256',secret).update(text).digest('hex'));
    return params.toString();
  };
  function post(path,body,headers={},opts={}) {
    return worker.fetch(new Request(url+path,{method:'POST',
      body:typeof body==='string'?body:JSON.stringify(body),
      headers:{'content-type':'application/json',...headers}}),{...env,...opts});
  }
  const submit=(data,tg=auth(),extra={},opts={})=>post('/api/submit',data,
    {authorization:'Bearer '+tg,origin:url,...extra},opts);
  let sequence=1;
  const command=(text,id=guest,extra={},secret=env.WEBHOOK_SECRET,opts={})=>post('/telegram',
    {update_id:sequence++,message:{message_id:sequence++,date:now(),from:{id,is_bot:false},chat:{id,type:'private'},text,...extra}},
    {'X-Telegram-Bot-Api-Secret-Token':secret},opts);
  return {auth,all,env,post,submit,command,calls,rows:()=>all('SELECT * FROM responses')};
}
function sample(episodes=['none'],note=null){
  const flow = new Survey(spec);flow.start();flow.answer(episodes,note);
  if(flow.id==='focus') flow.answer('tie');
  while(flow.id!=='done') flow.answer(null);
  return {submission_id:randomUUID(),adult_confirmed:true,consent_version:'2026-12-16',include_notes:!!note,response:flow.snapshot()};
}
test('exact browser engine, adult options only; all 3.0 routes allowed incl. assisted', async t=>{
  const {submit,auth,rows}=fixtures(t);
  const html=readFileSync(new URL('../web/index.html',import.meta.url),'utf8');
  assert.ok(html.includes(readFileSync(new URL('../server/engine.cjs',import.meta.url),'utf8')));
  assert.deepEqual(JSON.parse(html.match(/id="survey-data">([\s\S]*?)<\/script>/)[1]),spec);
  const choices=Object.keys(spec.branches);
  const paths=[null,['none'],['dk'],...choices.map(k=>[k]),choices.slice(0,3)];
  for(const [i,tags] of paths.entries()) assert.equal((await submit(sample(tags),auth(guest+i))).status,201);
  assert.equal(rows().length,paths.length);
});
test('trust only fresh signed initData; reject wrong key, duplicates, unsafe IDs and cross origin', async t=>{
  const {submit,auth,rows}=fixtures(t);
  for(const tg of ['',auth(guest,now()-3601),auth(guest,now()+60),auth(guest,now(),'bad'),
     auth(0),auth(-1),auth('123'),auth(2**54),auth()+'&user=x',auth().replace('included','excluded')]) {
    const r=await submit(sample(),tg);
    assert.equal(r.status,401);assert.equal(r.headers.get('cache-control'),'no-store');
    assert.equal((await r.json()).ok,false);
  }
  assert.equal((await submit(sample(),auth(),{origin:'https://other.test'})).status,403);
  assert.equal((await submit(sample(),auth(),{'content-type':'text/plain'})).status,415);
  assert.equal((await submit('x'.repeat(17000))).status,413);
  assert.equal((await submit('{')).status,400);
  for(const key of ['DATA_SECRET','BOT_TOKEN','WEBHOOK_SECRET','DB']) assert.equal((await submit(sample(),auth(),{},{[key]:undefined})).status,503);
  assert.equal((await submit(sample(),auth(),{},{INTAKE_PAUSED:'1'})).status,503);
  assert.equal(rows().length,0);
});
test('exact answer shape, route, age, status, consent, notes constraints', async t=>{
  const {submit,rows}=fixtures(t);
  for(const mutate of [b=>delete b.response.answers.focus,
    b=>b.adult_confirmed=false,b=>b.consent_version='unapproved',b=>b.include_notes='yes',
    b=>b.submission_id='wrong',b=>b.telegram_id=guest,b=>b.response.action_family='other',
    b=>b.response.focus_id='other',b=>b.response.version='2.2',
    b=>b.response.answers.age={value:'16_17',status:'answered',note:null},
    b=>b.response.answers.age.value='dk',b=>b.response.answers.age.note='wrong',
    b=>b.response.answers.age.status='not_asked',b=>b.response.answers.age.extra='anything',
    b=>b.response.answers.episodes.value=['none','dk'],b=>b.response.answers.episodes.value=['other','other']]){
    const data=sample(); mutate(data);assert.equal((await submit(data)).status,422);
  }
  for(const note of ['\0','a'.repeat(161),'\u202eabc','\ud800',' blank ']) {
    const b=sample(['other'],'x');b.response.answers.episodes.note=note;
    assert.equal((await submit(b)).status,422);
  }
  const b=sample(['other'],'consent required');b.include_notes=false;
  assert.equal((await submit(b)).status,422);
  assert.equal(rows().length,0);
});
test('first write wins atomically, payload mismatch rejected, no Telegram profile in DB',async t=>{
  const {submit,auth,rows}=fixtures(t);
  const first=sample();
  const status=await Promise.all([submit(first),submit(first)].map(async p=>(await p).status));
  assert.deepEqual(status.sort(),[200,201]);
  assert.equal((await submit({...sample(['dk']),submission_id:first.submission_id})).status,409);
  assert.equal((await submit(sample())).status,409);
  assert.equal((await submit(first,auth(guest+1))).status,201);
  assert.equal(rows().length,2);
  assert.notEqual(rows()[0].subject,rows()[1].subject);
  for(const value of [String(guest),'Не сохранять','signature','auth_date']) assert.equal(JSON.stringify(rows()).includes(value),false);
});
test('private commands: webhook secret, matching sender and owner required; sanitized export',async t=>{
  const {submit,command,calls,rows}=fixtures(t);
  assert.equal((await command('/start',guest,{},'incorrect')).status,401);
  for(const input of [{chat:{id:owner,type:'group'}},{chat:{id:guest,type:'private'}},{from:{id:owner,is_bot:true}},{date:0},{message_id:null},{forward_origin:{}}]) {
    await command('/export',owner,input);
  }
  await command('/export',guest);
  assert.equal(calls.length,0);
  assert.equal((await command('/start')).status,200);
  assert.equal(calls.pop().reply_markup.inline_keyboard[0][0].web_app.url.replace(/\/$/,''),url);
  const data=sample(['other'],'=1+2;"текст"\nзначение');
  assert.equal((await submit(data)).status,201);
  await command('/export',owner);
  const {to,file,data:csv}=calls.pop();
  assert.equal(to,String(owner));assert.match(file,/\.csv$/);assert.ok(!csv.includes('=1+2'));
  assert.ok(!csv.includes('текст'));assert.ok(csv.trim().split('\n').length===2);
  for(const value of [String(guest),data.submission_id,rows()[0].subject,String(rows()[0].created_at)]) assert.equal(csv.includes(value),false);
  await command('/my_data',owner);
  assert.equal(calls.pop().file,undefined);
  await command('/my_data');
  const doc=calls.pop();assert.equal(doc.to,String(guest));assert.deepEqual(JSON.parse(doc.data).response,data.response);
});
test('delete scoped to sender, revokes old initData; cron and reads enforce 90 day cutoff',async t=>{
  const {env,submit,auth,command,rows,all,calls}=fixtures(t);
  const old=auth(guest,now()-15);
  await submit(sample(),old);await submit(sample(),auth(guest+1));
  assert.equal(rows().length,2);
  await command('/delete_my_data',guest,{chat:{id:guest+1,type:'private'}});
  assert.equal(rows().length,2);
  await command('/delete_my_data');await command('/delete_my_data');
  assert.equal(rows().length,1);assert.equal((await submit(sample(),old)).status,401);
  assert.equal((await submit(sample(),auth(guest,now()+1))).status,201);
  all('UPDATE responses SET created_at=?',now()-90*86400);
  await command('/my_data');assert.equal(calls.pop().file,undefined);assert.equal(rows().length,0);
  await submit(sample(),auth(guest+1));all('UPDATE responses SET created_at=?',now()-91*86400);
  all('UPDATE revocations SET revoked_at=?',now()-7200);
  await worker.scheduled({},env,{});
  assert.equal(rows().length,0);assert.equal(all('SELECT * FROM revocations').length,0);
});
test('database and Telegram faults never reflect sensitive error content',async t=>{
  const {submit,auth,post,env}=fixtures(t);
  const broken={prepare(){throw Error(env.BOT_TOKEN)},batch(){}};
  const r=await submit(sample(),auth(),{},{DB:broken});
  assert.equal(r.status,503);assert.ok(!(await r.text()).includes(env.BOT_TOKEN));
  globalThis.fetch.mock.mockImplementation(async url=>{throw Error(url)});
  const id=guest;
  const webhook=await post('/telegram',{update_id:1,message:{message_id:1,date:now(),from:{id,is_bot:false},chat:{id,type:'private'},text:'/start'}},
    {'X-Telegram-Bot-Api-Secret-Token':env.WEBHOOK_SECRET});
  assert.equal(webhook.status,502);assert.ok(!(await webhook.text()).includes(env.BOT_TOKEN));
});

test('single-page GET/HEAD, private health, deny unconfigured/closed/pilot/nonowner', async t=>{
  const {env,auth,submit,rows}=fixtures(t);
  const get=(path,opts={},method='GET')=>worker.fetch(new Request(url+path,{method}),{...env,...opts});
  assert.equal(await (await get('/')).text(),readFileSync(new URL('../web/index.html',import.meta.url),'utf8'));
  assert.equal((await get('/index.html',{},'HEAD')).status,200);
  assert.equal((await get('/dist/server/index.js')).status,404);
  assert.deepEqual(await (await get('/api/health')).json(),{ok:true});
  assert.equal((await get('/api/health',{ADMIN_ID:''})).status,503);
  assert.equal((await get('/api/submit')).status,405);
  const pilot={ACCESS_MODE:'pilot'};
  assert.equal((await submit(sample(),auth(),{},pilot)).status,503);
  assert.equal((await submit(sample(),auth(),{},{ACCESS_MODE:'bogus'})).status,503);
  assert.equal((await submit(sample(),auth(owner),{},pilot)).status,201);
  assert.equal(rows().length,1);
});

test('config defaults to owner pilot; public requires operator and contact',async t=>{
  const {env,auth,submit}=fixtures(t);
  const config=async opts=>(await worker.fetch(new Request(url+'/api/config'),{...env,...opts})).json();
  assert.equal((await config({ACCESS_MODE:undefined})).mode,'pilot');
  assert.equal((await config({OPERATOR_LABEL:''})).intake_open,false);
  assert.equal((await config({OPERATOR_CONTACT:env.BOT_TOKEN})).operator_contact,null);
  assert.equal((await config({INTAKE_PAUSED:'1'})).intake_open,false);
  assert.equal((await config({})).intake_open,true);
  for(const key of ['OPERATOR_LABEL','OPERATOR_CONTACT','ACCESS_MODE']) {
    assert.equal((await submit(sample(),auth(),{},{[key]:undefined})).status,503);
  }
});
test('even opted-in notes reject obvious contacts, links and numbers without echoing',async t=>{
  const {submit,rows}=fixtures(t);
  for(const note of ['Контакт test@example.com','@username','Пишите на сайте: https://example.com','Пример.рф',
    'Сайт t.me/test','Телефон +7 (900) 000‑00‑00','Тест 0000 0000 0000 0000','Документ 12 34 567890','х＠у.ру']){
    const result=await submit(sample(['other'],note));
    assert.equal(result.status,422,note);assert.deepEqual(await result.json(),{ok:false,error:'notes_privacy'});
  }
  assert.equal(rows().length,0);
  assert.equal((await submit(sample(['other'],'Не нашёл сайт, пробовал 3 раза.'))).status,201);
});
test('late deletion erases a stale-session write made in transit; old delete retry preserves new record',async t=>{
  const {submit,auth,command,rows}=fixtures(t);
  const issued=now()-10, old=auth(guest,issued-15);
  assert.equal((await submit(sample(),old)).status,201);
  await command('/delete_my_data',guest,{date:issued});
  assert.equal(rows().length,0);
  assert.equal((await submit(sample(),old)).status,401);
  assert.equal((await submit(sample(),auth(guest,now()))).status,201);
  await command('/delete_my_data',guest,{date:issued});
  assert.equal(rows().length,1);
});
test('webhook_reply passes one action to Telegram without outbound fetch', async t=>{
  const {command,submit,auth,rows,env,calls}=fixtures(t);
  const local={TRANSPORT:'webhook_reply'};
  const noMethod=async a=> assert.deepEqual(await a.json(),{ok:true});
  assert.equal((await command('/start',guest,{},'incorrect',local)).status,401);
  await noMethod(await command('/start',guest,{chat:{id:guest,type:'group'}},undefined,local));
  await noMethod(await command('/export',guest,{},undefined,local));
  const welcome = await command('/start',guest,{},undefined,local);
  assert.equal(welcome.status,200);
  assert.equal(welcome.headers.get('cache-control'),'no-store');
  const msg=await welcome.json();
  assert.equal(msg.method,'sendMessage');assert.equal(msg.chat_id,guest);
  assert.equal(msg.reply_markup.inline_keyboard[0][0].web_app.url,url+'/');
  const uploadCommand=async (name,id)=>{
    const r=await command(name,id,{},undefined,local);
    assert.equal(r.status,200);assert.equal(r.headers.get('cache-control'),'no-store');
    assert.match(r.headers.get('content-type'),/^multipart\/form-data; boundary=/);
    const form=await r.formData();
    assert.equal(form.get('method'),'sendDocument');assert.equal(form.get('chat_id'),String(id));
    return form.get('document');
  };
  const b=sample(['other'],'Моя ситуация');
  assert.equal((await submit(b)).status,201);
  const csv=await uploadCommand('/export',owner);
  assert.match(csv.name,/\.csv$/);assert.match(await csv.text(),/version/);
  assert.ok(!(await csv.text()).includes('Моя ситуация'));
  const json=await uploadCommand('/my_data',guest);
  assert.deepEqual(JSON.parse(await json.text()).response,b.response);
  const del=await command('/delete_my_data',guest,{},undefined,local);
  assert.equal((await del.json()).method,'sendMessage');
  assert.equal(rows().length,0);
  assert.equal((await submit(b,auth(guest,now()-2))).status,401);
  const after=await command('/my_data',guest,{},undefined,local);
  assert.match((await after.json()).text,/нет твоих ответов/);
  const typo=await command('/start',guest,{},undefined,{TRANSPORT:'typo'});
  assert.equal(typo.status,503);
  assert.equal(calls.length,1);
  assert.equal(calls[0].chat_id,owner);
});
test('Bot API direct rejection does not count as a successful webhook delivery', async t=>{
  const {command}=fixtures(t);
  for(const status of [400,403,429,500]){
    globalThis.fetch.mock.mockImplementation(async ()=>Response.json({ok:false},{status}));
    const r=await command('/start');
    assert.equal(r.status,502);assert.deepEqual(await r.json(),{ok:false,error:'telegram_delivery_unavailable'});
  }
  globalThis.fetch.mock.mockImplementation(async ()=>Response.json({ok:false}));
  assert.equal((await command('/start')).status,502);
});

test('owner export includes every newly disclosed text answer but never legacy notes', async t=>{
  const {submit,auth,command,calls}=fixtures(t);
  const old=sample(['other'],'Старая закрытая заметка');
  assert.equal((await submit(old)).status,201);
  const fresh=sample(['other'],'=1+2;"Новый текст"\nВторая строка');
  fresh.consent_version='2026-12-16-full';
  assert.equal((await submit(fresh,auth(guest+1))).status,201);
  const plain=sample();
  plain.consent_version='2026-12-16-full';
  assert.equal((await submit(plain,auth(guest+2))).status,201);
  await command('/export',guest);
  assert.equal(calls.length,3);
  assert.ok(calls.every(c=>c.chat_id===owner && !c.file));
  await command('/export',owner);
  const csv=calls.pop().data;
  for(const item of spec.rules) assert.ok(csv.includes('"'+item.id+'_note"'));
  assert.ok(csv.includes(`"'=1+2;""Новый текст""\nВторая строка"`));
  assert.ok(!csv.includes('Старая закрытая заметка'));
});

test('browser end-to-end: signed isolated session, common storage/export, no duplicate notification, own deletion', async t=>{
  const {post,env,calls,rows,command}=fixtures(t);
  const get=(path,headers={},method='GET')=>worker.fetch(new Request(url+path,{method,headers}),env);
  const session=await get('/api/web/session');
  assert.equal(session.status,200);
  const cookie=session.headers.get('set-cookie');
  assert.match(cookie,/HttpOnly; Secure; SameSite=Strict/);
  const headers={origin:url,cookie:cookie.split(';')[0],'cf-connecting-ip':'203.0.113.5'};
  const b=sample(['other'],'Моя ситуация');
  b.consent_version='2026-12-16-full';
  const send=(h=headers)=>post('/api/web/submit',b,h,{TRANSPORT:'webhook_reply',NOTIFY_DIRECT:'1'});
  assert.equal((await send({...headers,origin:'https://outside.test'})).status,403);
  assert.equal((await send({...headers,cookie:headers.cookie+'0'})).status,401);
  assert.equal((await post('/api/submit',b,headers)).status,401);
  assert.equal((await send()).status,201);
  assert.equal((await send()).status,200);
  assert.equal(rows().length,1);
  assert.equal(calls.length,1);
  assert.equal(calls[0].chat_id,owner);
  assert.doesNotMatch(calls[0].text,/Моя ситуация/);
  await command('/export',owner);
  assert.match(calls[1].data,/"source"/);
  assert.match(calls[1].data,/"Моя ситуация".*"web"/);
  assert.equal((await (await get('/api/web/my-data')).json()).data,null);
  assert.deepEqual((await (await get('/api/web/my-data',headers)).json()).data.response,b.response);
  assert.equal((await get('/api/web/my-data',headers,'DELETE')).status,200);
  assert.equal((await send()).status,401);
  assert.equal(rows().length,0);
});
test('failed standalone Telegram delivery does not reverse a stored response',async t=>{
  const {submit,rows}=fixtures(t);
  globalThis.fetch.mock.mockImplementation(async()=>Response.json({ok:false},{status:503}));
  const answer=sample();
  assert.equal((await submit(answer)).status,201);
  assert.equal((await submit(answer)).status,200);
  assert.equal(globalThis.fetch.mock.callCount(),1);
  assert.equal(rows().length,1);
});

test('updated disclosure activates private full response independently for both sources',async t=>{
  const {submit,auth,post,env,calls,rows,command}=fixtures(t);
  env.TRANSPORT='webhook_reply';
  env.NOTIFY_DIRECT='1';
  const original=sample(['other'],'Не хватает простого способа заметить перемены');
  const v={...original,consent_version:'2026-12-17-telegram'};
  const session=await worker.fetch(new Request(url+'/api/web/session'),env);
  const cookie=session.headers.get('set-cookie').split(';')[0];
  const browser=()=>post('/api/web/submit',v,{cookie,origin:url});
  assert.equal((await browser()).status,201);
  assert.equal((await browser()).status,200);
  assert.equal((await submit(v)).status,201);
  assert.equal((await submit(v)).status,200);
  assert.equal(rows().length,2);
  assert.equal(calls.length,2);
  for(const [i,msg] of calls.entries()) {
    assert.equal(msg.chat_id,owner);
    assert.deepEqual(msg.link_preview_options,{is_disabled:true});
    assert.ok(!('parse_mode' in msg));
    assert.match(msg.text,i===0?/сайт/:/Telegram/);
    assert.match(msg.text,/Текст: Не хватает простого способа заметить перемены/);
    assert.doesNotMatch(msg.text,/episodes|not_asked|submission_id/);
  }
  assert.equal((await submit(original,auth(guest+55))).status,201);
  assert.doesNotMatch(calls.at(-1).text,/Не хватает/);
  const csv=await command('/export',owner);
  const doc=(await csv.formData()).get('document');
  assert.match(await doc.text(),/Не хватает простого способа заметить перемены/);
});

test('owner-only live delivery probe never writes answers',async t=>{
  const {command,calls,rows}=fixtures(t);
  const local={TRANSPORT:'webhook_reply'};
  assert.deepEqual(await (await command('/test_notice',guest,{},undefined,local)).json(),{ok:true});
  assert.equal(calls.length,0);
  assert.deepEqual(await (await command('/test_notice',owner,{},undefined,local)).json(),{ok:true});
  assert.equal(calls.length,1);
  assert.equal(calls[0].chat_id,owner);
  globalThis.fetch.mock.mockImplementation(async()=>Response.json({ok:false},{status:403}));
  const failed=await (await command('/test_notice',owner,{},undefined,local)).json();
  assert.equal(failed.method,'sendMessage');
  assert.match(failed.text,/http_403/);
  assert.equal(rows().length,0);
});

test('owner can pull most recent fully disclosed responses when direct delivery is unavailable',async t=>{
  const {submit,auth,env,calls,command,all}=fixtures(t);
  env.TRANSPORT='webhook_reply';
  const newest=sample(['other'],'Недавняя заметка');
  const earlier=sample(['other'],'Более ранняя заметка');
  newest.consent_version=earlier.consent_version='2026-12-17-telegram';
  assert.equal((await submit(earlier)).status,201);
  all('UPDATE responses SET created_at=?',now()-20);
  assert.equal((await submit(newest,auth(guest+2))).status,201);
  assert.equal((await submit(sample(['other'],'Скрытая старая заметка'),auth(guest+3))).status,201);
  assert.equal(calls.length,0);
  assert.deepEqual(await (await command('/new',guest)).json(),{ok:true});
  const one=await (await command('/new',owner)).json();
  assert.equal(one.method,'sendMessage');
  assert.equal(one.chat_id,owner);
  assert.match(one.text,/Недавняя заметка/);
  assert.doesNotMatch(one.text,/Скрытая старая заметка/);
  assert.match((await (await command('/new 2',owner)).json()).text,/Более ранняя заметка/);
  assert.match((await (await command('/new 3',owner)).json()).text,/анкеты нет/);
  assert.match(await (await (await command('/export',owner)).formData()).get('document').text(),/Недавняя заметка/);
});

test('both survey entry points offer the same square inline prize after confirmed delivery',async ()=>{
  for(const path of ['/','/web']) {
    const html=await (await worker.fetch(new Request(url+path),{})).text();
    assert.match(html,/После отправки тебя ждёт маленький подарок/);
    assert.match(html,/if\(\['success','duplicate'\]\.includes\(submitState\)\)\{\s+gift\(a\);/);
  }
  const image=await worker.fetch(new Request(url+'/prize.png'),{});
  assert.equal(image.headers.get('content-type'),'image/png');
  const bytes=Buffer.from(await image.arrayBuffer());
  assert.equal(bytes.readUInt32BE(16),840);
  assert.equal(bytes.readUInt32BE(20),840);
  assert.equal((await worker.fetch(new Request(url+'/prize.png',{method:'POST'}),{})).status,405);
});

test('gift renders from self-contained vector under the actual CSP on web and Telegram',async ()=>{
  for(const path of ['/','/web']) {
    const html=await (await worker.fetch(new Request(url+path),{})).text();
    const policy=html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)"/i)?.[1];
    assert.ok(policy?.split(';').some(s=>s.trim()==='img-src data:'),'do not relax the image policy');
    const artwork=html.match(/<template id="giftCard">([\s\S]*?)<\/template>/)?.[1];
    assert.ok(artwork && /<svg\b/.test(artwork) && /<path\b/.test(artwork),'visible inline prize vector');
    assert.doesNotMatch(artwork,/<(?:img|image|script|foreignObject|iframe|style)\b|\b(?:src|href)\s*=|\bon\w+\s*=|url\((?!#)/i);
    const claim=html.slice(html.indexOf('function gift(parent)'),html.indexOf('function webData(parent)'));
    assert.ok(claim.includes("get('giftCard').content.cloneNode(true)"));
    assert.doesNotMatch(claim,/\bfetch\(|\.src\s*=|\.href\s*=|\.download\b|window\.open/);
    assert.ok(!html.includes('/prize.png'),'no HTTP image dependency');
    assert.ok(html.includes('prefers-reduced-motion:reduce'));
  }
});

test('participant data commands are documented in privacy, not promoted in the survey or bot welcome',async t=>{
  const {command}=fixtures(t), mode={TRANSPORT:'webhook_reply'};
  for(const name of ['/start','/help']){
    const msg=await (await command(name,guest,{},undefined,mode)).json();
    assert.doesNotMatch(msg.text,/\/(?:my_data|delete_my_data|export|new)\b|личном чате/i);
    assert.match(msg.text,/\/privacy/);
    assert.equal(msg.reply_markup.inline_keyboard[0][0].web_app.url,url+'/');
  }
  const doc=await (await command('/privacy',guest,{},undefined,mode)).json();
  assert.match(doc.text,/\/my_data.*твоих|\/my_data.*своей анкеты/);
  assert.match(doc.text,/\/delete_my_data/);
  assert.doesNotMatch(doc.text,/\/(?:export|new)\b/);
  for(const path of ['/','/web']){
    const html=await (await worker.fetch(new Request(url+path),{})).text();
    const completion=html.match(/if\(\['success','duplicate'\]\.includes\(submitState\)\)\{([\s\S]*?)\n  \}/)?.[1];
    assert.match(completion,/gift\(a\);\s*return;/);
    assert.doesNotMatch(completion,/webData|botLink|\/my_data|в чате/);
    assert.match(html,/function privacy\(parent\)\{[\s\S]+if\(webMode\)webData\(det\)/);
    assert.match(html,/Организатор увидит ответы, включая написанный текст/);
  }
});

test('3.1 removes only the two approved steps while 3.0 remains readable and retryable',async t=>{
  const {submit,auth,post,rows,command,env}=fixtures(t);
  env.TRANSPORT='webhook_reply';
  const empty={status:'not_asked',value:null,note:null};
  function form(version,episodes,focus=null,age='21_24'){
    const flow=new Survey(spec,version);
    flow.start();flow.answer(episodes);
    if(flow.id==='focus') {
      // Preserve the established random picker; validate the route it actually chose.
      flow.answer(focus);
      if(focus==='tie') {
        assert.match(flow.focus_method??flow.mode,/^assisted$/);
        assert.ok(episodes.includes(flow.focus));
      }
    }
    while(flow.id!=='done') {
      const value=({payment:'self',paymentReason:'speed',age})[flow.id]??null;
      flow.answer(value,flow.id==='paymentReason'?'Историческое уточнение':null);
    }
    return {submission_id:randomUUID(),adult_confirmed:true,consent_version:'2026-12-17-telegram',include_notes:version==='3.0'&&flow.value('paymentReason')!==null,response:flow.snapshot()};
  }
  const old=form('3.0',['music']);
  assert.equal(old.response.answers.paymentReason.value,'speed');
  assert.equal((await submit(old)).status,201);
  assert.equal((await submit(old)).status,200);

  const self=form('3.1',['music'],'tie');
  assert.equal(self.response.version,'3.1');
  assert.equal(self.response.answers.payment.value,'self');
  assert.deepEqual(self.response.answers.paymentReason,empty);
  assert.equal(self.response.answers.age.value,'21_24');
  assert.equal((await submit(self,auth(guest+1))).status,201);
  assert.equal((await submit(self,auth(guest+1))).status,200);
  assert.equal((await submit({...self,consent_version:'2026-12-16-full'},auth(guest+20))).status,422);
  const disallowed=structuredClone(self);disallowed.response.answers.paymentReason=old.response.answers.paymentReason;disallowed.include_notes=true;
  assert.equal((await submit(disallowed,auth(guest+21))).status,422);
  const both=form('3.1',['music','other'],'tie');
  assert.equal(both.response.answers.focus.value,'tie');
  assert.equal(both.response.focus_method,'assisted');
  assert.equal((await submit(both,auth(guest+2))).status,201);

  assert.equal(form('3.0',['none']).response.answers.age.value,'21_24');
  assert.deepEqual(form('3.1',['none']).response.answers.age,empty);
  assert.equal(form('3.1',['dk']).response.answers.age.value,'21_24');
  assert.equal(form('3.1',null).response.answers.age.value,'21_24');
  assert.equal(form('3.1',['dk'],null,null).response.answers.age.status,'skipped');
  const short=form('3.1',['none']);
  const invalid=structuredClone(short);invalid.response.answers.age=form('3.1',['dk']).response.answers.age;
  assert.equal((await submit(invalid,auth(guest+22))).status,422);
  const {headers:sessionHeaders}=await worker.fetch(new Request(url+'/api/web/session'),env);
  const cookie=sessionHeaders.get('set-cookie').split(';')[0];
  const options={origin:url,cookie};
  assert.equal((await post('/api/web/submit',short,options)).status,201);
  assert.equal((await post('/api/web/submit',short,options)).status,200);
  const legacySession=await worker.fetch(new Request(url+'/api/web/session'),env);
  const legacyOpts={origin:url,cookie:legacySession.headers.get('set-cookie').split(';')[0]};
  assert.equal((await post('/api/web/submit',old,legacyOpts)).status,201);
  assert.equal((await post('/api/web/submit',old,legacyOpts)).status,200);
  assert.equal(rows().length,5);
  const csvData=await (await command('/export',owner)).formData();
  const csv=await csvData.get('document').text();
  assert.match(csv,/"paymentReason_status";"paymentReason_value";"paymentReason_has_note";"paymentReason_note";"age_status"/);
  assert.match(csv,/"3\.0".*Историческое уточнение/);
  assert.match(csv,/"3\.1".*"not_asked";"";"0";"";"not_asked";"";"0";"";"web"/);
  const newest=await (await command('/new',owner)).json();
  assert.match(newest.text,/Последний ответ/);
  const dm=await (await command('/new 5',owner)).json();
  assert.match(dm.text,/Ответ №5/);
});

test('active form keeps original routes and random choice copy with only intro and review edits',async ()=>{
  for(const path of ['/','/web']) {
    const html=await (await worker.fetch(new Request(url+path),{})).text();
    assert.match(html,/const FORM_VERSION='3\.0';/);
    assert.match(html,/id==='age'\?'Завершить':'Дальше'/);
    assert.doesNotMatch(html,/Опрос 3\.0|Если передумал, просто закрой опрос|Мои ответы ·/);
    assert.match(html,/Проверить ответы/);
    assert.match(html,/После отправки тебя ждёт маленький подарок/);
    assert.match(html,/"tie": "Не могу выбрать"/);
    assert.match(html,/Выберем один из отмеченных случаев наугад\./);
    assert.match(html,/id==='focus'\?'Без подробностей':'Пропустить'/);
    assert.match(html,/Math\.floor\(Math\.random\(\)\*this\.marks\.length\)/);
  }
});

test('both live modes use the approved cover, compact progress and real submission',async ()=>{
  for(const path of ['/','/web']) {
    const html=await (await worker.fetch(new Request(url+path),{})).text();
    assert.match(html,/landing cover-sheet/);
    assert.match(html,/const progressRow=el\(root,'div','','survey-progress'\)/);
    assert.match(html,/ПРОВЕРКА ОТВЕТОВ/);
    assert.match(html,/send-page reward/);
    assert.doesNotMatch(html,/Локальный прототип|Веб-прототип|Пройти ещё раз/);
    assert.match(html,/Ответы сохранены\./);
    assert.match(html,/Организатор увидит ответы, включая написанный текст/);
    assert.match(html,/fetch\(webMode\?'\/api\/web\/submit':'\/api\/submit'/);
    assert.equal(html.includes('telegram-web-app.js'),path==='/');
  }
});

test('Telegram question footer override is never emitted to the browser survey',async ()=>{
  for(const path of ['/','/index.html','/web','/web/']) {
    const html=await (await worker.fetch(new Request(url+path),{})).text();
    const style=html.match(/<style id="telegram-question-footer">([\s\S]+?)<\/style>/)?.[1];
    if(path.startsWith('/web')) {
      assert.equal(style,undefined);
      continue;
    }
    assert.ok(style);
    assert.match(style,/main\[data-screen\]>footer>\.actions\{/);
    assert.match(style,/grid-template-columns:repeat\(2,minmax\(0,1fr\)\)/);
    assert.match(style,/text-align:center/);
    assert.match(style,/button:only-child/);
  }
});

test('own situation moves to the bottom of the first list without changing canonical answer order',async ()=>{
  for(const path of ['/','/web']) {
    const html=await (await worker.fetch(new Request(url+path),{})).text();
    assert.match(html,/const displayed=id==='episodes'\s*\?\[\.\.\.x.options.filter\(\(\[key\]\)=>key!=='other'\),\.\.\.x.options.filter\(\(\[key\]\)=>key==='other'\)\]\s*:x.options/);
    assert.match(html,/if\(id==='episodes'&&key==='other'\)noteBox\(group\)/);
  }
  const flow=new Survey(spec);flow.start();
  assert.equal(flow.screen().options[0][0],'other');
  flow.answer(['music','other'],'Один свой пример');
  assert.deepEqual(flow.snapshot().answers.episodes,
    {status:'answered',value:['other','music'],note:'Один свой пример'});
});
