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
  assert.equal(calls.length,0);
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
  assert.equal(calls.length,0);
  await command('/export',owner);
  const csv=calls.pop().data;
  for(const item of spec.rules) assert.ok(csv.includes('"'+item.id+'_note"'));
  assert.ok(csv.includes(`"'=1+2;""Новый текст""\nВторая строка"`));
  assert.ok(!csv.includes('Старая закрытая заметка'));
});
