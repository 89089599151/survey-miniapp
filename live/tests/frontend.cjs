const assert=require('node:assert/strict');
const fs=require('node:fs');
const {chromium}=require('playwright');
const path=require('node:path');
const CHROME=process.env.CHROMIUM || path.resolve(__dirname,'../../browser-runtime/chrome-linux64/chrome');
const APP=path.resolve(__dirname,'../web/index.html');
const DOMAIN='https://survey.test', AUTH='auth_date=1234567890&hash=fake_for_test';
const note='О своём варианте';
(async()=>{
 const browser=await chromium.launch({executablePath:CHROME,headless:true});
 const sdk=(auth)=>"window.Telegram={WebApp:{initData:"+JSON.stringify(auth)+",ready(){},expand(){},setHeaderColor(){},setBackgroundColor(){},enableClosingConfirmation(){window.closing=true},disableClosingConfirmation(){window.closing=false}}}";
 async function setup(auth=AUTH,config={ok:true,mode:'public',operator_label:'Тестовый организатор',operator_contact:'@example',intake_open:true}){
  const ctx=await browser.newContext({viewport:{width:360,height:720},isMobile:true,hasTouch:true,serviceWorkers:'block'});
  const p=await ctx.newPage(), requests=[], plans=[], err=[];
  p.on('pageerror',e=>err.push(String(e)));p.setDefaultTimeout(2800);
  await p.route('**/*',async r=>{
   const url=r.request().url();
   if(url===DOMAIN+'/')return r.fulfill({status:200,contentType:'text/html; charset=utf-8',body:fs.readFileSync(APP,'utf8')});
   if(url.startsWith('https://telegram.org/js/telegram-web-app.js'))return r.fulfill({contentType:'text/javascript',body:sdk(auth)});
   if(url===DOMAIN+'/api/config'){assert.equal(r.request().headers().authorization,undefined);return r.fulfill({status:200,json:config})}
   if(url!==DOMAIN+'/api/submit'){err.push('Unexpected request '+url);return r.abort()}
   requests.push({method:r.request().method(),body:r.request().postDataJSON(),auth:r.request().headers().authorization});
   const plan=plans.shift();assert.ok(plan,'Unexpected POST');if(plan.abort)return r.abort();
   if(plan.defer)await plan.defer;
   return r.fulfill({status:plan.status,json:plan.result??{ok:false,error:'test'}});
  });
  await p.goto(DOMAIN+'/');return {p,ctx,requests,plans,err};
 }
 const at=async(p,id)=>assert.equal(await p.locator('main').getAttribute('data-screen'),id);
 async function choice(p,k){await p.locator('label:has(input[value="'+k+'"])').click();await p.click('#next')}
 async function begin(p){
  await at(p,'intro');assert.match(await p.locator('#start').innerText(),/18/);await p.click('#start');await at(p,'episodes');
 }
 async function simple(p){await begin(p);await choice(p,'none');await at(p,'age');
  assert.equal(await p.locator('input[value="16_17"]').count(),0);
  await p.click('#skip');await at(p,'done');}
 async function withNote(p){
  await begin(p);await p.locator('label:has(input[value="other"])').click();await p.locator('#note').fill(note);await p.click('#next');
  for(const id of ['episode','frequency','impact','action','effect','payment','age']){await at(p,id);await p.click('#skip')}
  await at(p,'done');
 }
 async function waitText(p,selector,rx){const loc=p.locator(selector).filter({hasText:rx});await loc.waitFor();return loc.innerText()}
 try{
  {
   const {p,ctx,requests,err}=await setup('');
   await at(p,'intro');assert.equal(await p.locator('#start').count(),0);
   assert.equal(await p.locator('#openBot').getAttribute('href'),'https://t.me/oprosnicheklive_bot');
   assert.equal(requests.length,0);assert.deepEqual(err,[]);await ctx.close();
  }
  {
   const {p,ctx,requests,plans,err}=await setup();
   await p.click('#decline');await at(p,'end');assert.equal(requests.length,0);
   await p.click('#restart');await simple(p);assert.equal(requests.length,0);
   plans.push({status:201,result:{ok:true}});
   await p.click('#submit');await waitText(p,'#submitMessage',/Ответы сохранены/);
   assert.equal(requests.length,1);const r=requests[0];
   assert.equal(r.method,'POST');assert.equal(r.auth,'Bearer '+AUTH);
   assert.match(r.body.submission_id,/^[\da-f-]{36}$/);assert.equal(r.body.adult_confirmed,true);assert.equal(r.body.consent_version,'2026-12-17-telegram');
   assert.deepEqual(r.body.response.answers.episodes.value,['none']);
   assert.equal(r.body.response.answers.age.status,'skipped');assert.equal(await p.locator('#submit').count(),0);assert.deepEqual(err,[]);await ctx.close();
  }
  {
   const {p,ctx,requests,plans,err}=await setup();
   await withNote(p);assert.equal(requests.length,0);
   plans.push({abort:true},{status:200,result:{ok:true}});
   await p.click('#submit');await waitText(p,'#submitMessage',/Не удалось подтвердить/);
   assert.equal(requests[0].body.response.answers.episodes.note,note);
   assert.equal(await p.locator('#back').count(),0);
   await p.click('#submit');await waitText(p,'#submitMessage',/Ответы сохранены/);
   assert.deepEqual(requests[0],requests[1]);assert.deepEqual(err,[]);await ctx.close();
  }
  {
   const {p,ctx,requests,plans,err}=await setup();
   await simple(p);
   let release;plans.push({status:401,defer:new Promise(r=>release=r)});
   await p.click('#submit');assert.equal(await p.locator('#submit').count(),0);
   assert.equal(await p.locator('#back').count(),0);
   release();await waitText(p,'#submitMessage',/Сессия Telegram/);
   assert.equal(await p.locator('#submit').count(),0);
   assert.equal(requests.length,1);assert.deepEqual(err,[]);await ctx.close();
  }
  {
   const {p,ctx,requests,plans,err}=await setup();
   await withNote(p);
   assert.equal(await p.locator('#includeNotes').count(),0);
   await waitText(p,'#exportDisclosure',/включая написанный текст/);
   plans.push({status:409,result:{ok:false,error:'already_submitted'}});
   await p.click('#submit');await waitText(p,'#submitMessage',/уже есть сохранённый ответ/);
   assert.equal(requests[0].body.include_notes,true);
   assert.equal(requests[0].body.response.answers.episodes.note,note);
   assert.equal(await p.locator('#submit').count(),0);
   assert.deepEqual(err,[]);await ctx.close();
  }
  {
   const {p,ctx,requests,err}=await setup();
   await begin(p);await p.locator('label:has(input[value="other"])').click();
   await p.locator('#note').fill(note);await p.click('#exit');await p.click('#cancelExit');
   assert.equal(await p.locator('#note').inputValue(),note);
   await p.click('#exit');await p.click('#confirmExit');await at(p,'intro');
   await begin(p);assert.equal(await p.locator('#note').inputValue(),'');
   assert.equal(requests.length,0);assert.deepEqual(err,[]);await ctx.close();
  }
  {
   const {p,ctx,requests,err}=await setup(AUTH,{ok:true,mode:'public',operator_label:null,operator_contact:null,intake_open:true});
   await waitText(p,'main p',/Приём ответов закрыт/);
   assert.equal(await p.locator('#start').count(),0);
   assert.equal(requests.length,0);assert.deepEqual(err,[]);await ctx.close();
  }
  {
   const {p,ctx,requests,err}=await setup(AUTH,{ok:true,mode:'pilot',operator_label:null,operator_contact:null,intake_open:true});
   await waitText(p,'main p',/Закрытая техническая проверка/);
   await begin(p);assert.equal(requests.length,0);assert.deepEqual(err,[]);await ctx.close();
  }
  {
   const {p,ctx,requests,plans,err}=await setup();
   await withNote(p);
   plans.push({status:422,result:{ok:false,error:'notes_privacy'}},{status:201,result:{ok:true}});
   await p.click('#submit');await waitText(p,'#submitMessage',/Заметки могут содержать личные данные/);
   await p.locator('#review-note-episodes').fill('Новый текст');
   assert.equal(await p.locator('#back').count(),1);
   await p.click('#submit');await waitText(p,'#submitMessage',/Ответы сохранены/);
   assert.equal(requests[0].body.include_notes,true);
   assert.equal(requests[1].body.include_notes,true);
   assert.notEqual(requests[0].body.submission_id,requests[1].body.submission_id);
   assert.equal(requests[1].body.response.answers.episodes.note,'Новый текст');
   assert.deepEqual(err,[]);await ctx.close();
  }
  console.log('Frontend: authenticated rendering, 18+ consent, no pre-submit POST, send, retry, duplicate prevention, stale and already-submitted Telegram states, disclosed note send and edit, discard, and intake gating tests passed');
 }finally{await browser.close()}
})().catch(err=>{console.error(err);process.exitCode=1});
