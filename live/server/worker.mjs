// Survey, SPEC and PAGE come from the verified same-origin build (see build.mjs).
const LEGACY_CONSENT_VERSION = '2026-12-16';
const EXPORT_CONSENT_VERSION = '2026-12-16-full';
const CONSENT_VERSION = '2026-12-17-telegram';
const SESSION = 3600;
const LIFE = 90 * 86400;
const PER_PAGE = 250;
const SKEW = 30;
const encoder = new TextEncoder();
const epoch = () => Math.floor(Date.now()/1000);
const bytes = s => encoder.encode(s);
const positive = n => Number.isSafeInteger(n) && n > 0;
const person = n => positive(n) && n < 2 ** 52;
const record = x => x !== null && typeof x === 'object' && !Array.isArray(x);
const shape = (x,fields) => record(x) && Object.keys(x).length === fields.length &&
  fields.every(key=>Object.hasOwn(x,key));
const current = (t,now) => positive(t) && now - t < SESSION && t <= now + SKEW;
const rules = SPEC.rules.map(rule=>rule.id);
const headers = {'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'};
function reply(status=200,error) {
  return Response.json(error ? {ok:false,error} : {ok:true},{status,headers});
}
class Refusal extends Error {
  constructor(status,reason) {super(reason);this.status=status}
}
function requireThat(ok,status,reason) {
  if(!ok) throw new Refusal(status,reason);
}
function configured(env) {
  return !!env.DB && typeof env.DB.prepare==='function' && typeof env.DB.batch==='function' &&
    typeof env.BOT_TOKEN==='string' && /^[a-zA-Z0-9_:-]{1,256}$/.test(env.BOT_TOKEN) &&
    typeof env.WEBHOOK_SECRET==='string' && /^[a-zA-Z0-9_-]{32,256}$/.test(env.WEBHOOK_SECRET) &&
    typeof env.DATA_SECRET==='string' && env.DATA_SECRET.trim().length>=32 &&
    new Set([env.BOT_TOKEN,env.WEBHOOK_SECRET,env.DATA_SECRET]).size===3 &&
    typeof env.ADMIN_ID==='string' && person(Number(env.ADMIN_ID)) && String(Number(env.ADMIN_ID))===env.ADMIN_ID;
}
function publicConfig(env) {
  function printable(value) {
    if(typeof value!=='string' || value.length>150 || /[\p{Cs}\p{Cc}\u202a-\u202e\u2066-\u2069]/u.test(value)) return null;
    const label=value.trim();
    if(!label || [env.BOT_TOKEN,env.WEBHOOK_SECRET,env.DATA_SECRET,env.ADMIN_ID].some(s=>s && label.includes(s))) return null;
    return label;
  }
  const operator_label=printable(env.OPERATOR_LABEL);
  const operator_contact=printable(env.OPERATOR_CONTACT);
  const mode=env.ACCESS_MODE==='public'?'public':'pilot';
  const intake_open=!!(configured(env) && ['0','false',undefined].includes(env.INTAKE_PAUSED) &&
    ['pilot','public',undefined].includes(env.ACCESS_MODE) && (mode==='pilot' || (operator_label && operator_contact)));
  return {ok:true,mode,operator_label,operator_contact,intake_open};
}
function accepting(env,user) {
  const config=publicConfig(env);
  return config.intake_open && (config.mode==='public'||String(user)===env.ADMIN_ID);
}
function publicOrigin(env,origin) {
  const app = new URL(env.PUBLIC_URL || origin);
  requireThat(app.protocol==='https:' && app.href===app.origin+'/',503,'unavailable');
  return app.origin;
}
async function readJson(req,limit) {
  const content = req.headers.get('content-type')||'';
  requireThat(/^application\/json(?:\s*;\s*charset\s*=\s*"?utf-8"?)?$/i.test(content),415,'json_required');
  requireThat(!req.headers.has('content-encoding') || req.headers.get('content-encoding')==='identity',415,'json_required');
  requireThat(Number(req.headers.get('content-length'))<=limit,413,'too_large');
  requireThat(req.body,400,'invalid_json');
  const reader = req.body.getReader();
  const data = new Uint8Array(limit);
  let length=0;
  try {
    while(true) {
      const {done,value}=await reader.read();
      if(done) break;
      if(length+value.length>limit) {
        await reader.cancel();
        throw new Refusal(413,'too_large');
      }
      data.set(value,length);
      length+=value.length;
    }
    return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(data.subarray(0,length)));
  } catch(e) {
    if(e instanceof Refusal) throw e;
    throw new Refusal(400,'invalid_json');
  } finally {reader.releaseLock()}
}

const hmacKey = key => crypto.subtle.importKey('raw',typeof key==='string'?bytes(key):key,
  {name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
const mac = async (key,value) => crypto.subtle.sign('HMAC',await hmacKey(key),bytes(value));
const hex = raw => Array.from(new Uint8Array(raw),v=>v.toString(16).padStart(2,'0')).join('');
const subjectFor = async (env,id) => hex(await mac(env.DATA_SECRET,'survey/3/subject:'+id));
async function webhookSecret(req,env) {
  const received=req.headers.get('X-Telegram-Bot-Api-Secret-Token');
  if(!received || !/^[a-zA-Z0-9_-]{32,256}$/.test(received)) return false;
  // Verify a MAC rather than comparing secret strings with variable-time equality.
  const key=await hmacKey(env.DATA_SECRET);
  const proof=await crypto.subtle.sign('HMAC',key,bytes('hook:'+env.WEBHOOK_SECRET));
  return crypto.subtle.verify('HMAC',key,proof,bytes('hook:'+received));
}

async function session(req,env,now) {
  // https://core.telegram.org/bots/webapps#validating-data-received-via-the-mini-app
  const header=req.headers.get('authorization')||'';
  if(header.length>16384 || !/^Bearer [\x21-\x7e]+$/.test(header)) return null;
  const raw=header.slice(7);
  if(raw.startsWith('?') || raw.includes('#') || /%(?![\da-f]{2})/i.test(raw)) return null;
  const pairs=new URLSearchParams(raw);
  const names=new Set();
  for(const [name,value] of pairs) {
    if(!/^[a-zA-Z0-9_]+$/.test(name) || /[\u0000\r\n]/.test(value) || names.has(name)) return null;
    names.add(name);
  }
  const hash=pairs.get('hash');
  if(!hash || !/^[a-f0-9]{64}$/.test(hash)) return null;
  pairs.delete('hash'); // Retain Telegram's optional "signature" in the HMAC scheme.
  pairs.sort();
  const signed=Array.from(pairs,([name,value])=>name+'='+value).join('\n');
  const key=await hmacKey(await mac('WebAppData',env.BOT_TOKEN));
  const signature=Uint8Array.from(hash.match(/../g),b=>parseInt(b,16));
  if(!await crypto.subtle.verify('HMAC',key,signature,bytes(signed))) return null;
  const date=Number(pairs.get('auth_date'));
  if(String(date)!==pairs.get('auth_date') || !current(date,now)) return null;
  try {
    const user=JSON.parse(pairs.get('user'));
    if(!record(user) || !person(user.id) || ![false,undefined].includes(user.is_bot)) return null;
    return {id:user.id,date};
  } catch {return null}
}

// Conservative heuristic, not anonymization. Reject the entire request, not just
// the suspect line, so the participant can review it or submit without notes.
function personalText(note) {
  const clean=note.normalize('NFKC').replace(/\p{Cf}/gu,'');
  return /@|(?:https?|ftp|tg):|www\.|[\p{L}\d]\.\p{L}{2,}/iu.test(clean) ||
    /\p{Nd}(?:[\s\p{Pd}()+./#№]*\p{Nd}){5}/u.test(clean);
}
function canonicalSubmission(body) {
  const fields=['submission_id','adult_confirmed','consent_version','response'];
  if(record(body)&&Object.hasOwn(body,'include_notes')) fields.push('include_notes');
  if(!shape(body,fields) || body.adult_confirmed!==true || ![LEGACY_CONSENT_VERSION,EXPORT_CONSENT_VERSION,CONSENT_VERSION].includes(body.consent_version) ||
     typeof body.submission_id!=='string' || !/^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/i.test(body.submission_id)) return null;
  const {response:r,include_notes:notes=false}=body;
  if(typeof notes!=='boolean' || !shape(r,['version','focus_id','focus_method','action_family','answers']) ||
     !['3.0','3.1'].includes(r.version) || (r.version==='3.1' && body.consent_version!==CONSENT_VERSION) ||
     !shape(r.answers,rules)) return null;
  for(const key of rules) {
    const a=r.answers[key];
    if(!shape(a,['status','value','note'])) return null;
    if(a.note!==null && (!notes || typeof a.note!=='string' || a.note.trim()!==a.note ||
       !a.note || Array.from(a.note).length>160 || /[\p{Cs}\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u.test(a.note))) return null;
    if(a.value!==null && (key==='episodes' ?
       !Array.isArray(a.value) || a.value.length>3 || a.value.some(v=>typeof v!=='string') :
       typeof a.value!=='string')) return null;
  }
  // Replay only visited questions. No client-supplied skip, branch or metadata is trusted.
  const flow = new Survey(SPEC,r.version);
  flow.start();
  try {
    while(flow.id!=='done') {
      const key=flow.id;
      const answer=r.answers[key];
      if(key==='focus' && answer.value==='tie') {
        // The respondent already drew a topic. Don't draw again or accept an unmarked one.
        if(!flow.marks.includes(r.focus_id)) return null;
        flow.answer(r.focus_id);
        flow.items.focus.value='tie';
        flow.mode='assisted';
      } else {
        flow.answer(answer.value,answer.note);
      }
    }
  } catch {return null}
  const rebuilt=flow.snapshot();
  if(rebuilt.focus_id!==r.focus_id || rebuilt.focus_method!==r.focus_method ||
     rebuilt.action_family!==r.action_family) return null;
  for(const key of rules) {
    const expected=rebuilt.answers[key], a=r.answers[key];
    if(expected.status!==a.status || expected.note!==a.note || JSON.stringify(expected.value)!==JSON.stringify(a.value)) return null;
  }
  for(const answer of Object.values(rebuilt.answers)) {
    if(answer.note===null) continue;
    requireThat(!personalText(answer.note),422,'notes_privacy');
    answer.note=answer.note.normalize('NFC');
  }
  return JSON.stringify({consent_version:body.consent_version,adult_confirmed:true,include_notes:notes,response:rebuilt});
}

const stmt = (db,sql,...params) => db.prepare(sql).bind(...params);
function purge(db,now) {
  return [
    stmt(db,'DELETE FROM responses WHERE created_at <= ?',now-LIFE),
    stmt(db,'DELETE FROM revocations WHERE revoked_at <= ?',now-SESSION)
  ];
}
async function transaction(db,now,...statements) {
  const results=await db.batch([...purge(db,now),...statements]);
  if(!Array.isArray(results) || results.length!==2+statements.length || results.some(r=>r.success===false)) {
    throw new Error('transaction');
  }
  return results.slice(2);
}
async function submissionStep(stage, action) {
  try {return await action()}
  catch(e) {
    if(!(e instanceof Refusal)) {
      // Only fixed codes; never log auth, SQL parameters or survey contents.
      const m=String(e?.message??'');
      const code=Object.entries({
        sqlite:/SQLITE_ERROR/i,constraint:/SQLITE_CONSTRAINT|constraint failed/i,
        d1:/D1_ERROR/i,result:/transaction|reading 'results'|reading 'changes'/i,
        bind:/bind|parameter/i,type:/not a function|undefined/i,timeout:/timeout/i
      }).filter(([,pattern])=>pattern.test(m)).map(([k])=>k).join(',')||'other';
      console.error('survey_submit:'+stage+':'+code);
    }
    throw e;
  }
}
async function submit(req,env,origin,now,ctx) {
  requireThat((!req.headers.has('origin') || req.headers.get('origin')===origin) &&
    (!req.headers.has('sec-fetch-site') || req.headers.get('sec-fetch-site')==='same-origin'),403,'origin');
  const user=await session(req,env,now);
  requireThat(user,401,'invalid_session');
  requireThat(accepting(env,user.id),503,'paused');
  return storeSubmission(req,env,now,ctx,{subject:await subjectFor(env,user.id),date:user.date},'telegram');
}
async function storeSubmission(req,env,now,ctx,user,source) {
  const body=await readJson(req,16384);
  if(source==='web') requireThat([EXPORT_CONSENT_VERSION,CONSENT_VERSION].includes(body?.consent_version),422,'invalid_submission');
  let payload=canonicalSubmission(body);
  requireThat(payload,422,'invalid_submission');
  if(source==='web') payload=JSON.stringify({...JSON.parse(payload),source});
  const db=env.DB;
  const subject=user.subject;
  const sid=body.submission_id.toLowerCase();
  const revocations=source==='web'?'web_revocations':'revocations';
  // One transaction: prune, test revocation, insert once per subject, inspect the winning row.
  const [insert,read]=await submissionStep('db',()=>transaction(db,now,
    stmt(db,'INSERT INTO responses (subject,submission_id,created_at,payload) '+
      `SELECT ?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM ${revocations} WHERE subject=? AND revoked_at>=?) `+
      'ON CONFLICT(subject) DO NOTHING',subject,sid,now,payload,subject,user.date),
    stmt(db,'SELECT submission_id,payload FROM responses WHERE subject=? AND created_at>? '+
      `AND NOT EXISTS (SELECT 1 FROM ${revocations} WHERE subject=? AND revoked_at>=?)`,
      subject,now-LIFE,subject,user.date)));
  const existing=read.results[0];
  requireThat(existing,401,'invalid_session');
  requireThat(existing.submission_id===sid && existing.payload===payload,409,'already_submitted');
  if(insert.meta.changes>0) {
    if(env.TRANSPORT==='webhook_reply' && env.NOTIFY_DIRECT!=='1') return reply(201);
    const delivery=notifyOwner(env,JSON.parse(payload),source)
      .catch(()=>console.error('survey_notification:delivery_unavailable'));
    if(typeof ctx?.waitUntil==='function') ctx.waitUntil(delivery);
    else await delivery;
    return reply(201);
  }
  return reply();
}

function notifyOwner(env,payload,source) {
  return deliverOwner({...env,TRANSPORT:'direct'},payload,source);
}
function deliverOwner(env,payload,source,headingPrefix='Новый ответ') {
  const heading=headingPrefix+' в «Опросничке» ('+(source==='web'?'сайт':'Telegram')+')';
  const send=text=>telegram(env,'sendMessage',{
    chat_id:Number(env.ADMIN_ID),text,link_preview_options:{is_disabled:true}
  });
  if(payload.consent_version!==CONSENT_VERSION) return send(heading+'. Ответы: /export');
  const r=payload.response, reader=new Survey(SPEC,r.version);
  reader.focus=r.focus_id;
  reader.items=r.answers;
  const blocks=[];
  for(const id of rules) {
    const a=r.answers[id];
    if(a.status==='not_asked') continue;
    reader.id=id;
    const screen=reader.screen();
    const values=[a.value].flat();
    const labels=values.map(value=>screen.options.find(([key])=>key===value)?.[1]||value);
    const answer=a.status==='skipped'?'Пропущено':
      id==='focus'&&a.value==='tie'?'Случайный выбор: '+reader.branch.label:labels.join('; ');
    blocks.push(screen.q+'\n'+answer+(payload.include_notes && a.note?'\nТекст: '+a.note:''));
  }
  const message=heading+'\n\n'+blocks.join('\n\n');
  if(message.length<=4000) return send(message);
  return sendFile(env,Number(env.ADMIN_ID),'Ответ Опросничка.txt','text/plain;charset=utf-8',message,heading);
}

function csvCell(value) {
  // Quote every cell, keep paragraphs inside quoted cells, and neutralize formulas.
  let s=String(value??'').replace(/\r\n?/g,'\n').replace(/(?!\n)[\p{Cc}\p{Cf}\u2028\u2029]/gu,' ');
  if(/^\s*[=+\-@＝＋－＠]/u.test(s)) s="'"+s;
  return '"'+s.replaceAll('"','""')+'"';
}
function exportCsv(records) {
  const line=cells=>cells.map(csvCell).join(';');
  const columns=['version','focus_id','focus_method','action_family',
    ...rules.flatMap(id=>[id+'_status',id+'_value',id+'_has_note',id+'_note']),'source'];
  const rows=records.map(({payload})=>{
    const {response:r,consent_version,include_notes,source='telegram'}=JSON.parse(payload);
    // Never broaden the disclosure for responses submitted on the old form.
    const canExportText=[EXPORT_CONSENT_VERSION,CONSENT_VERSION].includes(consent_version) && include_notes===true;
    return line([r.version,r.focus_id,r.focus_method,r.action_family,...rules.flatMap(id=>{
      const a=r.answers[id];
      return [a.status,Array.isArray(a.value)?a.value.join('|'):a.value,a.note!==null?1:0,canExportText?a.note:null];
    }),source]);
  });
  return '\uFEFF'+[line(columns),...rows].join('\r\n')+'\r\n';
}

async function telegram(env,method,body) {
  const multipart=body instanceof FormData;
  // Telegram can execute a Bot API method from the authenticated webhook response.
  // This requests delivery; the response cannot tell us whether Telegram succeeded.
  if(env.TRANSPORT==='webhook_reply') {
    if(!multipart) return Response.json({method,...body},{headers});
    // Encode the method and attachment in Telegram's documented response format.
    const action=new FormData();
    action.set('method',method);
    for(const [key,value] of body) action.append(key,value);
    return new Response(action,{headers});
  }
  try {
    const response=await fetch('https://api.telegram.org/bot'+env.BOT_TOKEN+'/'+method,{
      method:'POST',redirect:'error',signal:AbortSignal.timeout(10000),
      headers:multipart?{}:{'Content-Type':'application/json'},
      body:multipart?body:JSON.stringify(body)
    });
    if(!response.ok || (await response.json()).ok!==true) throw new Error('delivery');
    return reply();
  } catch {
    // Don't retain the URL (which embeds the token) or Telegram's error message.
    throw new Refusal(502,'telegram_delivery_unavailable');
  }
}
function sendText(env,id,text,button) {
  const body={chat_id:id,text};
  if(button) body.reply_markup={inline_keyboard:[[{text:'Открыть опрос',web_app:{url:button}}]]};
  return telegram(env,'sendMessage',body);
}
function sendFile(env,id,filename,mime,data,caption) {
  const form=new FormData();
  form.set('chat_id',String(id));
  form.set('document',new Blob([data],{type:mime}),filename);
  form.set('caption',caption);
  return telegram(env,'sendDocument',form);
}

function privateCommand(update,now) {
  const m=update?.message;
  if(!Number.isSafeInteger(update?.update_id) || update.update_id<0 ||
     !positive(m?.message_id) || !current(m.date,now) || typeof m.text!=='string' ||
     m.chat?.type!=='private' || !person(m.from?.id) || m.chat.id!==m.from.id ||
     m.from.is_bot!==false || m.forward_origin || m.forward_date || m.via_bot ||
     m.sender_chat || m.is_automatic_forward || m.business_connection_id) return null;
  const match=m.text.trim().match(/^\/(start|help|privacy|my_data|delete_my_data|export|new|test_notice)(?:@oprosnicheklive_bot)?(?: ([a-z0-9_-]{1,64}))?$/i);
  if(!match) return null;
  const command=match[1].toLowerCase(), param=match[2];
  if(param && command!=='start' && !(['export','new'].includes(command) && /^[1-9]\d{0,4}$/.test(param))) return null;
  return {command,id:m.from.id,date:m.date,page:['export','new'].includes(command)&&param?Number(param):1};
}
async function webhook(req,env,origin,now) {
  requireThat(await webhookSecret(req,env),401,'invalid_webhook');
  const action=privateCommand(await readJson(req,65536),now);
  // Acknowledge unrelated updates silently: no bot calls, database reads or echoes.
  if(!action) return reply();
  requireThat([undefined,'direct','webhook_reply'].includes(env.TRANSPORT),503,'unavailable');
  const {command,id,date,page}=action;
  const db=env.DB;
  if(command==='test_notice') {
    if(String(id)!==env.ADMIN_ID) return reply();
    let result='network';
    try {
      const delivery=await fetch('https://api.telegram.org/bot'+env.BOT_TOKEN+'/sendMessage',{
        method:'POST',redirect:'error',signal:AbortSignal.timeout(3500),
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify({chat_id:Number(env.ADMIN_ID),text:'Тест уведомлений Опросничка. Это проверка, не ответ участника.'})
      });
      result=delivery.ok?(await delivery.json()).ok===true?'ok':'api':'http_'+delivery.status;
    } catch {}
    console.error('survey_notice_probe:'+result);
    if(result==='ok') return reply();
    // Independently ask Telegram itself to relay the result of the direct send.
    return sendText({...env,TRANSPORT:'webhook_reply'},id,'Тест прямой доставки Опросничка: '+result+'. Анкета в базу не добавлялась.');
  }
  if(command==='new') {
    if(String(id)!==env.ADMIN_ID) return reply();
    const [lookup]=await transaction(db,now,stmt(db,
      `SELECT payload FROM responses
       WHERE created_at>? AND json_extract(payload,'$.consent_version')=?
       ORDER BY created_at DESC,subject ASC LIMIT 1 OFFSET ?`,now-LIFE,CONSENT_VERSION,page-1));
    if(!lookup.results.length) return sendText(env,id,page===1?
      'Пока нет сохранённых анкет с согласием на получение ответа в Telegram. Для общей таблицы используй /export.':
      'На этой позиции анкеты нет. /new показывает самый свежий ответ.');
    const payload=JSON.parse(lookup.results[0].payload);
    return deliverOwner(env,payload,payload.source,page===1?'Последний ответ':'Ответ №'+page+' от последнего');
  }
  if(command==='export') {
    if(String(id)!==env.ADMIN_ID) return reply();
    const [pageData]=await transaction(db,now,stmt(db,
      'SELECT payload FROM responses WHERE created_at>? ORDER BY subject LIMIT ? OFFSET ?',
      now-LIFE,PER_PAGE+1,(page-1)*PER_PAGE));
    const rows=pageData.results.slice(0,PER_PAGE);
    const more=pageData.results.length>rows.length;
    if(!rows.length) return sendText(env,id,page===1?'Сохранённых ответов пока нет.':'На этой странице ответов нет.');
    return sendFile(env,id,'survey-3-page-'+page+'.csv','text/csv;charset=utf-8',exportCsv(rows),
      'Ответов: '+rows.length+'. Текст включён только для анкет с новой формой отправки.'+
      (more?'\nСледующая страница: /export '+(page+1):''));
  } else if(command==='delete_my_data') {
    const subject=await subjectFor(env,id);
    // A slow delivery must also remove writes that arrived in the meantime.
    // Process a given command time only once so retries cannot erase a new response.
    await transaction(db,now,
      stmt(db,'DELETE FROM responses WHERE subject=? AND NOT EXISTS '+
        '(SELECT 1 FROM revocations WHERE subject=? AND revoked_at>=?)',subject,subject,date),
      stmt(db,'INSERT INTO revocations (subject,revoked_at) VALUES (?,?) '+
        'ON CONFLICT(subject) DO UPDATE SET revoked_at=MAX(revoked_at,excluded.revoked_at)',subject,date));
    return sendText(env,id,'Удаление анкеты из рабочей базы обработано. '+
      'Уже скачанные выгрузки, сообщения в Telegram и резервные копии не меняются. Чтобы ответить заново, открой опрос ещё раз.');
  } else if(command==='my_data') {
    const subject=await subjectFor(env,id);
    const [found]=await transaction(db,now,stmt(db,
      'SELECT payload FROM responses WHERE subject=? AND created_at>?',subject,now-LIFE));
    if(!found.results.length) return sendText(env,id,'В рабочей базе нет твоих ответов.');
    return sendFile(env,id,'my-survey.json','application/json',
      JSON.stringify(JSON.parse(found.results[0].payload),null,2),
      'Твои ответы в формате JSON. Файл останется в этом чате и после удаления записи из базы.');
  } else {
    await transaction(db,now);
    const open=accepting(env,id);
    const info=publicConfig(env);
    const operator=info.operator_label && info.operator_contact?
      '\nОрганизатор: '+info.operator_label+'. Контакт: '+info.operator_contact+'.':'';
    const intro=open?'Что в последнее время давалось труднее, чем хотелось? Расскажи об одном случае. '+
      'Это поможет выбрать идею полезного сервиса. Участие добровольное, с 18 лет.':
      'Сейчас опрос закрыт для новых ответов.';
    if(command==='privacy') return sendText(env,id,
      'Ответы хранятся в рабочей базе до 90 дней. Организатор может получить ответы, включая написанный текст, в закрытой выгрузке и своём личном чате с ботом. Ответы не публикуются.'+operator+
      '\n\n/my_data — получить копию своей анкеты\n/delete_my_data — удалить её из рабочей базы. Уже скачанные выгрузки, сообщения в Telegram и резервные копии не меняются.');
    return sendText(env,id,intro+operator+'\n\nКак храним ответы: /privacy.',open?origin+'/':null);
  }
}

const WEB_COOKIE='__Host-survey';
const webCookie=(value,ttl)=>WEB_COOKIE+'='+value+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+ttl;
async function webSession(req,env,now) {
  const values=(req.headers.get('Cookie')||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(WEB_COOKIE+'='));
  if(values.length!==1) return null;
  const token=values[0].slice(WEB_COOKIE.length+1);
  const match=token.match(/^([0-9a-f]{48})\.([1-9][0-9]{0,11})\.([0-9a-f]{64})$/);
  if(!match) return null;
  const [,id,t,sig]=match,date=Number(t);
  if(date>now+SKEW || date<=now-LIFE) return null;
  const key=await hmacKey(env.DATA_SECRET);
  if(!await crypto.subtle.verify('HMAC',key,Uint8Array.from(sig.match(/../g),v=>parseInt(v,16)),
    bytes('survey/web/session:'+id+'.'+t))) return null;
  return {subject:hex(await mac(env.DATA_SECRET,'survey/web/subject:'+id)),date};
}
async function webLimit(req,env,now,action,limit) {
  const ip=req.headers.get('CF-Connecting-IP');
  if(!ip || !/^[a-f0-9.:]{2,45}$/i.test(ip)) return; // Local verification has no edge IP.
  const window=now-now%3600;
  const bucket=hex(await mac(env.DATA_SECRET,'survey/web/limit:'+action+':'+window+':'+ip));
  const results=await env.DB.batch([
    stmt(env.DB,'DELETE FROM web_limits WHERE expires<=?',now),
    stmt(env.DB,'INSERT INTO web_limits(bucket,expires,count) VALUES (?,?,1) ON CONFLICT(bucket) DO UPDATE SET count=count+1 RETURNING count',bucket,window+3600)]);
  requireThat(results[1]?.results?.[0]?.count<=limit,429,'rate_limited');
}
async function webRoute(req,env,origin,now,path,ctx) {
  requireThat(!req.headers.has('authorization'),401,'invalid_session');
  const write=req.method!=='GET';
  requireThat((write?req.headers.get('origin')===origin:
    !req.headers.has('origin')||req.headers.get('origin')===origin) &&
    (!req.headers.has('sec-fetch-site')||['same-origin','none'].includes(req.headers.get('sec-fetch-site'))),403,'origin');
  const user=await webSession(req,env,now);
  const config=publicConfig(env);
  const open=config.mode==='public'&&config.intake_open;
  if(path==='/api/web/session') {
    requireThat(req.method==='GET',405,'method_not_allowed');
    requireThat(open,503,'paused');
    if(user) return reply();
    await webLimit(req,env,now,'session',40);
    const raw=hex(crypto.getRandomValues(new Uint8Array(24)))+'.'+now;
    const token=raw+'.'+hex(await mac(env.DATA_SECRET,'survey/web/session:'+raw));
    return Response.json({ok:true},{headers:{...headers,'Set-Cookie':webCookie(token,LIFE)}});
  }
  if(path==='/api/web/submit') {
    requireThat(req.method==='POST',405,'method_not_allowed');
    requireThat(open,503,'paused');
    requireThat(user,401,'invalid_session');
    await webLimit(req,env,now,'submit',50);
    return storeSubmission(req,env,now,ctx,user,'web');
  }
  requireThat(path==='/api/web/my-data',404,'not_found');
  requireThat(['GET','DELETE'].includes(req.method),405,'method_not_allowed');
  if(req.method==='GET') {
    if(!user) return Response.json({ok:true,data:null},{headers});
    const [found]=await transaction(env.DB,now,stmt(env.DB,
      'SELECT payload FROM responses WHERE subject=? AND created_at>?',user.subject,now-LIFE));
    return Response.json({ok:true,data:found.results.length?JSON.parse(found.results[0].payload):null},{headers});
  }
  if(user) {
    await transaction(env.DB,now,
      stmt(env.DB,'DELETE FROM responses WHERE subject=?',user.subject),
      stmt(env.DB,'INSERT INTO web_revocations (subject,revoked_at) VALUES (?,?) ON CONFLICT(subject) DO UPDATE SET revoked_at=MAX(revoked_at,excluded.revoked_at)',user.subject,now));
  }
  return Response.json({ok:true},{headers:{...headers,'Set-Cookie':webCookie('',0)}});
}
async function route(req,env,ctx) {
  const url=new URL(req.url);
  const path=url.pathname;
  if(path==='/prize.png') {
    if(!['GET','HEAD'].includes(req.method)) return reply(405,'method_not_allowed');
    const image=Uint8Array.from(atob(GIFT),char=>char.charCodeAt(0));
    return new Response(req.method==='HEAD'?null:image,{headers:{...headers,
      'Content-Type':'image/png','Cache-Control':'public, max-age=3600',
      'Content-Length':String(image.length)}});
  }
  const isPage=path==='/'||path==='/index.html'||path==='/web'||path==='/web/';
  const isConfig=path==='/api/config';
  const isHealth=path==='/api/health';
  if(isPage || isConfig || isHealth) {
    if(!['GET','HEAD'].includes(req.method)) return reply(405,'method_not_allowed');
    if(isPage) return new Response(req.method==='HEAD'?null:path.startsWith('/web')?PAGE.replace(/<script[^>]+telegram-web-app\.js[^>]*><\/script>/i,'').replace(/<style id="telegram-question-footer">[\s\S]*?<\/style>/i,''):PAGE,{
      headers:{...headers,'Content-Type':'text/html; charset=utf-8',
        'Permissions-Policy':'camera=(), microphone=(), geolocation=()'}});
    if(isConfig) return new Response(req.method==='HEAD'?null:JSON.stringify(publicConfig(env)),
      {headers:{...headers,'Content-Type':'application/json'}});
    requireThat(configured(env),503,'unavailable');
    publicOrigin(env,url.origin);
    const check=await stmt(env.DB,'SELECT ? AS ok FROM responses,revocations LIMIT 0',1).all();
    requireThat(check.success!==false,503,'unavailable');
    return req.method==='HEAD'?new Response(null,{headers}):reply();
  }
  if(path.startsWith('/api/web/')) {
    requireThat(configured(env),503,'unavailable');
    const origin=publicOrigin(env,url.origin);
    requireThat(url.origin===origin,403,'origin');
    return webRoute(req,env,origin,epoch(),path,ctx);
  }
  if(path!=='/api/submit' && path!=='/telegram') return reply(404,'not_found');
  if(req.method!=='POST') return reply(405,'method_not_allowed');
  requireThat(configured(env),503,'unavailable');
  const origin=publicOrigin(env,url.origin);
  requireThat(url.origin===origin,403,'origin');
  return path==='/api/submit'?submissionStep('request',()=>submit(req,env,origin,epoch(),ctx)):webhook(req,env,origin,epoch());
}

export default {
  async fetch(req,env,ctx) {
    try {return await route(req,env,ctx)}
    catch(e) {
      // Neither Telegram API URLs nor requests/DB errors belong in responses or logs.
      return e instanceof Refusal?reply(e.status,e.message):reply(503,'unavailable');
    }
  },
  async scheduled(_event,env) {
    try {const now=epoch(); await transaction(env.DB,now,stmt(env.DB,'DELETE FROM web_revocations WHERE revoked_at<=?',now-LIFE),stmt(env.DB,'DELETE FROM web_limits WHERE expires<=?',now))}
    catch {throw new Error('retention_failed')}
  }
};

