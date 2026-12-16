class Survey {
  constructor(spec,version=spec.version){
    if(!['3.0','3.1'].includes(version))throw Error('Unknown survey version');
    this.spec=spec;this.rules=spec.rules;this.version=version;this.reset()
  }
  reset(){this.items={};this.order=[];this.index=-1;this.focus=null;this.mode=null;this.id='intro'}
  start(){if(this.id!=='intro')throw Error('Already started');this.index=0;this.order=['episodes'];this.id='episodes'}
  value(key){return this.items[key]?.value??null}
  get branch(){return this.spec.branches[this.focus]||{}}
  get marks(){return (this.value('episodes')||[]).filter(k=>Object.hasOwn(this.spec.branches,k))}
  get facts(){
    const impact=this.value('impact'), action=this.value('action'), outcome=this.value('outcome');
    return {
      multiple:this.marks.length>1, hasFocus:this.focus!==null,
      tried:action!==null&&!['none','dk'].includes(action),
      highImpact:['moderate','much'].includes(impact),
      significant:['moderate','much'].includes(impact)||(impact==='little'&&['weekly','most_days'].includes(this.value('frequency'))),
      barrier:(action==='none'||['part','no'].includes(outcome))&&!!this.branch.follow?.[action],
      needEffect:!(outcome==='full'&&['none','little'].includes(impact)),
      selfPaid:this.value('payment')==='self'
    };
  }
  screen(){
    const id=this.id, c=this.spec.common, b=this.branch, rule=this.rules.find(r=>r.id===id);
    const x={id,stage:rule?.stage||0,q:'',hint:'',options:[],...c[id]};const text=k=>k==='other'?c.episodes.own:this.spec.branches[k].label;
    if(id==='episodes'){
      x.options=['other',...Object.keys(this.spec.branches).filter(k=>k!=='other')].map(k=>[k,text(k)]);
      x.options.push(['none',x.none],['dk',x.dk]);x.multi=true;x.note=c.episodes.ownHint;
    }
    if(id==='focus'){x.options=this.marks.map(k=>[k,text(k)]);x.options.push(['tie',x.tie]);}
    if(id==='episode'){x.q=b.episode;x.options=b.goalOptions;x.note=this.focus==='other'?null:x.text}
    if(id==='action'){
      x.q=b.action;x.options=b.actions.map(([a,t])=>[a,t]);if(!x.options.some(([a])=>a==='dk'))x.options.push(['dk','Не помню']);
      x.note=c.action?.text||'Можно назвать способ или сервис. Без имён и контактов.';
    }
    if(id==='outcome')x.q=b.outcome||x.q;
    if(id==='follow'){Object.assign(x,b.follow[this.value('action')]);x.note='Можешь коротко уточнить. Без личных данных.'}
    if(id==='effect'){x.q=b.effect;x.options=b.effectOptions}
    if(id==='payment')x.hint=b.paymentHint||x.hint;
    if(id==='paymentReason')x.note=x.text;
    if(id==='age')x.options=x.options.filter(([k])=>k!=='lt16');
    if(id==='done')Object.assign(x,this.value('episodes')?.[0]==='none'?c.noIssue:c.finish);
    return x;
  }
  back(){
    if(this.index<0)return;
    this.index--;
    this.id=this.order[this.index]||'intro';
    if(this.id==='intro')this.reset();
  }
  answer(value,note=null){
    if(['intro','done'].includes(this.id))throw Error('No active question');
    const screen=this.screen(), keys=screen.options.map(([k])=>k);
    if(value!==null){
      if(screen.multi){
        if(!Array.isArray(value)||!value.length||value.length>3||new Set(value).size!==value.length||
          value.some(k=>!keys.includes(k))||(value.length>1&&value.some(k=>['none','dk'].includes(k)))) throw Error('Invalid set');
        value=keys.filter(k=>value.includes(k));
      }else if(!keys.includes(value))throw Error('Invalid option');
    }
    const showNote=screen.note&&value!==null&&(this.id!=='episodes'||value.includes('other'))&&!(this.id==='action'&&['dk','none'].includes(value))&&!(this.id==='follow'&&value!=='other');
    const answer={status:value===null?'skipped':'answered',value,note:showNote&&typeof note==='string'?Array.from(note.trim()).slice(0,160).join('')||null:null};
    if(JSON.stringify(answer)!==JSON.stringify(this.items[this.id])){
      for(const k of this.order.slice(this.index+1)) delete this.items[k];
      this.order.length=this.index+1; this.items[this.id]=answer;
      if(this.id==='episodes'){
        this.focus=this.marks.length===1?this.marks[0]:null;this.mode=this.focus?'single':null;
      }else if(this.id==='focus'){
        this.focus=value==='tie'?this.marks[Math.floor(Math.random()*this.marks.length)]:value;
        this.mode=value==='tie'?'assisted':value?'recent':null;
      }
    }
    const facts=this.facts;
    const pos=this.rules.findIndex(r=>r.id===this.id);
    // Keep legacy question slots for a stable export, but let each version visit
    // only its own screens; an invisible answer is not_asked, not skipped.
    const eligible=r=>this.version==='3.0'||(r.id!=='paymentReason'&&(r.id!=='age'||this.value('episodes')?.[0]!=='none'));
    const next=this.rules.slice(pos+1).find(r=>eligible(r)&&r.if.every(k=>facts[k]))?.id||'done';
    this.order[++this.index]=next;this.id=next;
  }
  snapshot(){
    const missing={status:'not_asked',value:null,note:null};
    const answers=Object.fromEntries(this.rules.map(({id})=>[id,this.items[id]??missing]));
    const action_family=this.branch.actions?.find(([k])=>k===this.value('action'))?.[2]??(this.value('action')==='dk'?'dk':null);
    return JSON.parse(JSON.stringify({version:this.version,focus_id:this.focus,focus_method:this.mode,action_family,answers}));
  }
}
if(typeof module!=='undefined')module.exports=Survey;
