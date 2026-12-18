'use strict';
const root=document.getElementById('app'), notice=document.getElementById('notice');
const STORE='password-note-v1', ITER=600000, enc=new TextEncoder(), dec=new TextDecoder('utf-8',{fatal:true});
const rand=n=>crypto.getRandomValues(new Uint8Array(n)), b64=a=>btoa(Array.from(new Uint8Array(a),x=>String.fromCharCode(x)).join('')), un64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const id=()=>crypto.randomUUID();
const titleKey=s=>s.trim().toLocaleLowerCase('ko');
function duplicateIds(accounts){const seen=new Set(),duplicates=new Set();for(const a of accounts){const k=titleKey(a.title);if(seen.has(k))duplicates.add(a.id);else seen.add(k);}return duplicates;}
function duplicateCount(accounts,title,exclude){return accounts.filter(a=>a.id!==exclude&&titleKey(a.title)===titleKey(title)).length;}
let fieldSequence=0;
function directInput(i){if(i.type==='file')return;i.addEventListener('click',()=>{if(document.activeElement!==i)i.focus();});}
let env=null,key=null,data=null,epoch=0,busy=false,tab='Account',search='',opened=new Set(),revealed=new Set(),notes=new Set(),history=new Set(),editor=null,timer,searchMode=false,backupMode='',preparedBackup=null,autoPending=true,faceController=null;
let draftFields=null,draftSerial=0,viewPacket=null,viewPending=Promise.resolve(),viewSerial=0;
const el=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e;};
const add=(parent,...children)=>{for(const c of children)if(c)parent.append(c);return parent;};
function button(label,fn,cls=''){const b=el('button',label,cls);b.type='button';b.addEventListener('click',fn);return b;}
function field(parent,label,value='',type='text'){const group=el('div',undefined,'input-group'),l=el('label',label),i=el(type==='textarea'?'textarea':'input');if(type!=='textarea')i.type=type;i.id='pn-input-'+(++fieldSequence);l.htmlFor=i.id;i.value=value;i.autocomplete='off';i.spellcheck=false;if(type==='text'||type==='password'||type==='textarea')i.inputMode='text';directInput(i);add(group,l,i);parent.append(group);return i;}
function msg(s){notice.textContent=s;notice.className='on';clearTimeout(timer);timer=setTimeout(()=>{notice.className='';notice.textContent='';},3500);}
function fail(e){console.warn(e.name);msg('작업 실패: 입력값, 비밀번호 또는 저장 공간을 확인하세요.');}
async function aes(raw){return crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);}
async function pwkey(password,salt){const k=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:ITER,hash:'SHA-256'},k,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
async function seal(k,bytes,context){const iv=rand(12);return {iv:b64(iv),ct:b64(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(context)},k,bytes))};}
async function unseal(k,v,context){if(!v||typeof v.iv!=='string'||typeof v.ct!=='string'||un64(v.iv).length!==12)throw Error('format');return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:un64(v.iv),additionalData:enc.encode(context)},k,un64(v.ct)));}
async function wrap(raw,password){const salt=rand(16);return {salt:b64(salt),...await seal(await pwkey(password,salt),raw,'PN1-password')};}
async function unwrap(w,password){if(un64(w.salt).length!==16)throw Error('salt');const raw=await unseal(await pwkey(password,un64(w.salt)),w,'PN1-password');if(raw.length!==32)throw Error('key');return raw;}
const blank=()=>({accounts:[],financial:[]});
function validate(d){const str=s=>typeof s==='string',hist=h=>Array.isArray(h)&&h.length<=5&&h.every(str),ident=x=>str(x)&&x.length>0,ids=new Set();function unique(x){if(!ident(x)||ids.has(x))return false;ids.add(x);return true;}if(!d||!Array.isArray(d.accounts)||!Array.isArray(d.financial))throw Error('schema');for(const a of d.accounts){if(!a||!unique(a.id)||!ident(a.title)||!str(a.account)||!str(a.password)||!str(a.memo)||!hist(a.history))throw Error('account');}for(const g of d.financial){if(!g||!unique(g.id)||!ident(g.title)||!str(g.memo)||!Array.isArray(g.fields))throw Error('financial');for(const f of g.fields){if(!f||!unique(f.id)||!hist(f.history)||!(f.kind==='login'&&str(f.account)&&str(f.password)||f.kind==='custom'&&ident(f.name)&&str(f.value)))throw Error('field');}}return d;}
function write(next){localStorage.setItem(STORE,JSON.stringify(next));env=next;}
function read(){const s=localStorage.getItem(STORE);if(!s)return null;const x=JSON.parse(s);if(x.v!==1||!x.pw||!x.data)throw Error('format');return x;}
async function decryptVault(e,raw){return validate(JSON.parse(dec.decode(await unseal(await aes(raw),e.data,'PN1-data'))));}
function resetUI(){draftFields=null;opened.clear();revealed.clear();notes.clear();history.clear();editor=null;search='';searchMode=false;backupMode='';preparedBackup=null;tab='Account';}
function lock(preserve=true){
 if(key&&data){if(preserve)captureView();else{++viewSerial;viewPacket=null;}}
 epoch++;faceController?.abort();autoPending=true;if(key)key.fill(0);key=null;data=null;resetUI();root.replaceChildren();notice.className='';notice.textContent='';render();
}
function isCurrent(t){return t===epoch&&!document.hidden;}
function draftValues(){return Object.fromEntries(Object.entries(draftFields||{}).map(([n,f])=>[n,f.value]));}
// Revision only: inputs are not written to persistent storage.
function saveDraft(){if(key&&editor)++draftSerial;}
function clearDraft(){++draftSerial;if(env?.draft){const next={...env};delete next.draft;write(next);}editor=null;draftFields=null;}
function leaveEditor(){if(!editor)return true;if(!confirm('작성 중인 내용을 취소할까요?'))return false;try{clearDraft();return true;}catch(e){fail(e);return false;}}
function captureView(){
 const seq=++viewSerial,raw=key.slice();viewPacket=null;
 const snapshot={tab,search,searchMode,opened:[...opened],notes:[...notes],history:[...history],scroll:window.scrollY,editor:editor?{...editor}:null,values:editor?{...(editor.draftValues||{}),...draftValues()}:null};
 const json=JSON.stringify(snapshot);
 viewPending=(async()=>{try{const packet=await seal(await aes(raw),enc.encode(json),'PN1-view');if(seq===viewSerial)viewPacket=packet;}catch{if(seq===viewSerial)viewPacket=null;}finally{raw.fill(0);}})();
}
async function resumeDraft(t){
 await viewPending;if(!isCurrent(t)||!key)return;
 const packet=viewPacket,legacy=!packet&&env?.draft;if(!packet&&!legacy)return;
 const raw=key.slice();try{
  const d=JSON.parse(dec.decode(await unseal(await aes(raw),packet||legacy,packet?'PN1-view':'PN1-draft')));
  if(!isCurrent(t)||!key)return;
  if(['Account','Financial','Settings'].includes(d.tab))tab=d.tab;
  if(packet){search=typeof d.search==='string'?d.search:'';searchMode=!!d.searchMode;opened=new Set(d.opened||[]);notes=new Set(d.notes||[]);history=new Set(d.history||[]);}
  const e=d.editor,v=d.values;
  if(e){if(!v||!['account','financial','memo','field'].includes(e.type)||!['Account','Financial'].includes(d.tab)||Object.values(v).some(x=>typeof x!=='string'))throw Error('draft');
   const list=(e.type==='account'||e.kind==='accounts')?data.accounts:data.financial;const obj=e.objId?list.find(x=>x.id===e.objId):null;
   if((e.objId&&!obj)||(['memo','field'].includes(e.type)&&!obj)||(e.fieldId&&!obj?.fields?.some(x=>x.id===e.fieldId))||(e.type==='field'&&!['custom','login'].includes(e.kind))||(e.type==='memo'&&!['accounts','financial'].includes(e.kind)))throw Error('draft target');
   editor=e;editor.draftValues=v;if(!packet&&e.objId)opened.add(e.objId);
  }
  if(legacy){const next={...env};delete next.draft;write(next);}
  viewPacket=null;++viewSerial;const y=packet&&Number.isFinite(d.scroll)?d.scroll:0;requestAnimationFrame(()=>{if(isCurrent(t)&&key)window.scrollTo(0,y);});
 }catch(e){if(isCurrent(t)&&key){viewPacket=null;++viewSerial;msg('이전 화면 복원 실패 · 저장된 데이터는 유지됩니다.');}}finally{raw.fill(0);}
}
async function run(fn){if(busy)return;busy=true;const t=epoch;try{await fn(t);}catch(e){if(t===epoch)fail(e);}finally{busy=false;if(t!==epoch&&!key)render();}}
async function commit(mut,finishEditor=false){await run(async t=>{if(!key||!data)return;const copy=structuredClone(data),raw=key.slice(),rev=draftSerial;try{mut(copy);validate(copy);const packet=await seal(await aes(raw),enc.encode(JSON.stringify(copy)),'PN1-data');if(!isCurrent(t))return;if(finishEditor&&rev!==draftSerial){msg('입력 내용이 변경되었습니다. 다시 저장하세요.');return;}const next={...env,data:packet};if(finishEditor)delete next.draft;write(next);data=copy;if(finishEditor){++draftSerial;editor=null;draftFields=null;}render();msg('저장 완료');}finally{raw.fill(0);}});}
function unlockView(){const p=el('section',undefined,'lock');add(p,add(el('div',undefined,'brand'),el('h1','Password Note'),el('div','v1.0.4','brand-version')),el('p',env?'앱 비밀번호로 잠금을 해제하세요.':'처음 사용합니다. 앱 비밀번호를 설정하세요 (최소 4자 · 12자 이상 권장).','small'));const pw=field(p,'앱 비밀번호','','password'), confirmPw=env?null:field(p,'비밀번호 확인','','password');if(!env)add(p,el('p','4자리 숫자는 10,000가지뿐입니다. 실제 계정·금융정보에는 사용하지 말고 테스트용으로만 설정하세요.','small'));pw.autocomplete=env?'current-password':'new-password';if(confirmPw)confirmPw.autocomplete='new-password';const go=()=>{if(faceController){faceController.abort();msg('패스키 요청을 닫은 뒤 비밀번호로 다시 시도하세요.');return;}autoPending=false;return run(async t=>{const password=pw.value;const confirmation=confirmPw?.value;pw.value='';if(confirmPw)confirmPw.value='';if(!password||(!env&&(password.length<4||password!==confirmation))){msg('새 비밀번호는 4자 이상이며 확인값과 같아야 합니다.');return;}let raw;try{if(env){raw=await unwrap(env.pw,password);const d=await decryptVault(env,raw);if(!isCurrent(t))return;key=raw;raw=null;data=d;}else{raw=rand(32);const d=blank();const next={v:1,pw:await wrap(raw,password),data:await seal(await aes(raw),enc.encode(JSON.stringify(d)),'PN1-data')};if(!isCurrent(t))return;write(next);key=raw;raw=null;data=d;}resetUI();await resumeDraft(t);if(isCurrent(t))render();}finally{raw?.fill(0);}});};add(p,button(env?'잠금 해제':'보관함 만들기',go,'primary'));pw.addEventListener('keydown',e=>{if(e.key==='Enter'&&env)go();});if(env?.face)add(p,button('패스키 / Face ID로 잠금 해제',()=>faceUnlock(false)));add(p,el('p','비밀번호 분실 시 복구할 수 없습니다. 암호화 백업을 안전하게 보관하세요.','small'));root.append(p);}
function valRow(parent,label,value,token,plain=false,del=null){const row=el('div',undefined,'field'),v=el('div',undefined,'value');add(v,el('div',label,'small'),el('div',plain||revealed.has(token)?value:'••••••••'));const show=button(revealed.has(token)?'숨기기':'보기',()=>{revealed.has(token)?revealed.delete(token):revealed.add(token);render();});const copy=button('복사',async()=>{try{await navigator.clipboard.writeText(value);msg('복사됨 · 사용 후 클립보드를 지우세요.');}catch{msg('복사 실패');}});show.classList.add('compact');copy.classList.add('compact');if(plain)row.classList.add('plain');if(del)row.classList.add('with-delete');add(row,v,plain?null:show,copy,del?button('삭제',del,'compact danger history-delete'):null);parent.append(row);}
function actions(parent,...buttons){parent.append(add(el('div',undefined,'actions'),...buttons));}
function edit(e){if(busy||!leaveEditor())return;editor=e;render();saveDraft();}
function noteSection(parent,obj,kind){add(parent,el('div','Memo','small'),el('div',obj.memo||'-','memo'),button('메모 수정',()=>edit({type:'memo',kind,objId:obj.id}),'compact'));}
function deleteHistory(token,i,expected){if(busy||!leaveEditor()||!confirm('이 이전 값만 삭제할까요? 현재 값은 유지됩니다.'))return;for(const k of [...revealed])if(k.startsWith(token+'-h'))revealed.delete(k);commit(d=>{const x=d.accounts.find(a=>a.id===token)||d.financial.flatMap(g=>g.fields).find(f=>f.id===token);if(!x||x.history[i]!==expected)throw Error('history changed');x.history.splice(i,1);});}
function historySection(parent,h,token){if(!h.length)return;actions(parent,button(history.has(token)?'이력 닫기':`이력 (${h.length})`,()=>{history.has(token)?history.delete(token):history.add(token);for(const k of [...revealed])if(k.startsWith(token+'-h'))revealed.delete(k);render();}));if(history.has(token))h.forEach((v,i)=>valRow(parent,`이전 ${i+1}`,v,token+'-h'+i,false,()=>deleteHistory(token,i,v)));}
function remove(kind,objId,fieldId){if(busy||!leaveEditor()||!confirm('삭제할까요?'))return;commit(d=>{if(fieldId){const g=d.financial.find(x=>x.id===objId);g.fields=g.fields.filter(x=>x.id!==fieldId);}else d[kind]=d[kind].filter(x=>x.id!==objId);});}
function detail(obj){const p=el('div',undefined,'detail');if(tab==='Account'){valRow(p,'Password',obj.password,obj.id);historySection(p,obj.history,obj.id);add(p,el('div','Memo','small'),el('div',obj.memo||'-','memo'),button('메모 수정',()=>edit({type:'memo',kind:'accounts',objId:obj.id}),'compact'));actions(p,button('수정',()=>edit({type:'account',objId:obj.id}),'compact'),button('삭제',()=>remove('accounts',obj.id),'compact danger'));}else{for(const f of obj.fields){const g=el('div',undefined,'group');if(f.kind==='login'){add(g,el('div','ID / PWD','small'));valRow(g,'Account',f.account,f.id+'-account',true);valRow(g,'Password',f.password,f.id);}else valRow(g,f.name,f.value,f.id);historySection(g,f.history,f.id);actions(g,button('수정',()=>edit({type:'field',objId:obj.id,fieldId:f.id,kind:f.kind}),'compact'),button('삭제',()=>remove('financial',obj.id,f.id),'compact danger'));p.append(g);}actions(p,button('+ 항목 추가',()=>edit({type:'field',objId:obj.id,kind:'custom'})));noteSection(p,obj,'financial');actions(p,button('Title 수정',()=>edit({type:'financial',objId:obj.id}),'compact'),button('삭제',()=>remove('financial',obj.id),'compact danger'));}return p;}
function entryList(host){host.replaceChildren();const sheet=el('div',undefined,'sheet'),head=el('div',undefined,'table-row head');add(head,el('span','Title'),el('span','Account'),el('span',''));sheet.append(head);const q=search.toLocaleLowerCase(),duplicates=tab==='Account'?duplicateIds(data.accounts):new Set();const rows=(tab==='Account'?data.accounts:data.financial).filter(o=>[o.title,o.account||'',o.memo,...(o.fields||[]).flatMap(f=>[f.name||'',f.account||''])].some(v=>v.toLocaleLowerCase().includes(q))).sort((a,b)=>a.title.localeCompare(b.title,'ko',{sensitivity:'base'})||(a.account||'').localeCompare(b.account||''));for(const o of rows){const box=el('div',undefined,'entry'),account=tab==='Account'?o.account:(o.fields.find(f=>f.kind==='login')?.account||'');const b=button('',()=>{if(busy||!leaveEditor())return;if(opened.has(o.id)){opened.delete(o.id);revealed.clear();history.clear();notes.delete(o.id);}else opened.add(o.id);editor=null;render();},'table-row');b.setAttribute('aria-expanded',String(opened.has(o.id)));add(b,el('span',o.title,duplicates.has(o.id)?'duplicate-title':''),el('span',account||'—'),el('span',opened.has(o.id)?'▴':'▾'));box.append(b);if(opened.has(o.id))box.append(detail(o));sheet.append(box);}if(!rows.length)sheet.append(el('div','등록된 항목이 없습니다.','empty'));host.append(sheet);}
function nextHistory(old,now,h){return old===now||old===''?h:[old,...h].slice(0,5);}
function editorField(parent,label,name,value='',type='text'){
 const wrap=el('div',undefined,'editor-input');parent.append(wrap);const i=field(wrap,label,value,type);i.setAttribute('autocapitalize','none');i.setAttribute('autocorrect','off');
 draftFields[name]=i;const changed=()=>saveDraft();i.addEventListener('input',changed);i.addEventListener('change',changed);
 // Native long-press Paste remains enabled; explicit paste is an optional user gesture.
 const paste=button('붙여넣기',async()=>{const t=epoch,active=editor,start=i.selectionStart??i.value.length,end=i.selectionEnd??start;
  try{if(!navigator.clipboard?.readText)throw Error('clipboard');const txt=await navigator.clipboard.readText();
   if(!isCurrent(t)||!key||editor!==active||draftFields?.[name]!==i){if(!document.hidden)msg('잠금 해제 후 다시 붙여넣으세요.');return;}
   try{i.setRangeText(txt,start,end,'end');}catch{i.value=i.value.slice(0,start)+txt+i.value.slice(end);}saveDraft();msg('붙여넣기 완료');
  }catch{if(isCurrent(t))msg('붙여넣기 권한을 확인하거나 입력란을 길게 눌러 붙여넣으세요.');}
 },'compact editor-paste');paste.setAttribute('aria-label',label+' 붙여넣기');wrap.append(paste);if(type==='password'){const toggle=button('보기',()=>{const show=i.type==='password';i.type=show?'text':'password';toggle.textContent=show?'숨기기':'보기';toggle.setAttribute('aria-pressed',String(show));},'compact editor-paste');toggle.setAttribute('aria-label',label+' 보기 또는 숨기기');toggle.setAttribute('aria-pressed','false');wrap.classList.add('with-toggle');wrap.insertBefore(toggle,paste);}return i;
}
function editorView(){const e=editor,restored=e.draftValues||{};delete e.draftValues;draftFields={};const p=el('section',undefined,'panel');const existing=e.objId?(e.type==='account'||e.kind==='accounts'?data.accounts:data.financial).find(o=>o.id===e.objId):null;add(p,el('h2',e.type==='field'?`항목 ${e.fieldId?'수정':'추가'} — ${existing.title}`:e.type==='memo'?'메모 수정':`${e.type==='account'?'Account':'Financial'} ${e.objId?'수정':'추가'}`));add(p,el('p','다른 앱에서 돌아와 인증하면 작성하던 화면에서 계속 입력할 수 있습니다.','small'));let title,account,password,memo,name,value,kind=e.kind;const f=e.fieldId?existing.fields.find(x=>x.id===e.fieldId):null;if(e.type==='account'){title=editorField(p,'Title','title',restored.title??existing?.title);account=editorField(p,'Account','account',restored.account??existing?.account);password=editorField(p,'Password','password',restored.password??existing?.password,'password');memo=editorField(p,'Memo','memo',restored.memo??existing?.memo,'textarea');}else if(e.type==='financial'){title=editorField(p,'Title','title',restored.title??existing?.title);}else if(e.type==='memo'){memo=editorField(p,'Memo','memo',restored.memo??existing.memo,'textarea');}else{if(!f){const l=el('label','항목 유형'),s=el('select');for(const [v,n] of [['custom','사용자 지정 항목'],['login','ID / PWD']]){const opt=el('option',n);opt.value=v;s.append(opt);}s.value=kind;s.addEventListener('change',()=>{if(busy){s.value=e.kind;return;}const v=draftValues();editor={...e,kind:s.value,draftValues:v};render();saveDraft();});l.append(s);p.append(l);}if(kind==='login'){account=editorField(p,'Account','account',restored.account??f?.account);password=editorField(p,'Password','password',restored.password??f?.password,'password');}else{name=editorField(p,'항목 이름','name',restored.name??f?.name);value=editorField(p,'저장할 값','value',restored.value??f?.value,'password');}}
 actions(p,button('저장',()=>{const titleVal=title?.value.trim(),nameVal=name?.value.trim(),av=account?.value,pv=password?.value,mv=memo?.value,vv=value?.value;if(busy||!key||editor!==e)return;if(title&&!titleVal||name&&!nameVal){msg('이름을 입력하세요.');return;}if(e.type==='account'&&(!existing||titleKey(existing.title)!==titleKey(titleVal))){const n=duplicateCount(data.accounts,titleVal,e.objId);if(n&&!confirm('중복 Title 확인\n\n'+titleVal+'은(는) 이미 '+n+'개 등록되어 있습니다.\n동일한 Title로 저장하시겠습니까?'))return;if(!key||editor!==e||document.hidden)return;}saveDraft();commit(d=>{if(e.type==='account'){const x=d.accounts.find(o=>o.id===e.objId);if(x){x.history=nextHistory(x.password,pv,x.history);Object.assign(x,{title:titleVal,account:av,password:pv,memo:mv});}else d.accounts.push({id:id(),title:titleVal,account:av,password:pv,memo:mv,history:[]});}else if(e.type==='financial'){const x=d.financial.find(o=>o.id===e.objId);if(x)x.title=titleVal;else{const n=id();d.financial.push({id:n,title:titleVal,memo:'',fields:[]});opened.add(n);}}else if(e.type==='memo'){d[e.kind].find(o=>o.id===e.objId).memo=mv;}else{const g=d.financial.find(o=>o.id===e.objId),x=g.fields.find(o=>o.id===e.fieldId);const vals=kind==='login'?{account:av,password:pv}:{name:nameVal,value:vv};if(x){x.history=nextHistory(kind==='login'?x.password:x.value,kind==='login'?pv:vv,x.history);Object.assign(x,vals);}else g.fields.push({id:id(),kind,history:[],...vals});}},true);},'primary'),button('취소',()=>{if(busy)return;try{clearDraft();render();}catch(e){fail(e);}}));return p;}
async function faceKey(result){const r=result?.prf?.results?.first;if(!r||r.byteLength!==32)throw Error('PRF unsupported');return aes(r);}
async function faceEnable(){await run(async t=>{if(!key||!window.PublicKeyCredential||!navigator.credentials)throw Error('unsupported');const raw=key.slice(),salt=rand(32);try{const cred=await navigator.credentials.create({publicKey:{challenge:rand(32),rp:{name:'Password Note'},user:{id:rand(32),name:'password-note-local',displayName:'Password Note'},pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],authenticatorSelection:{authenticatorAttachment:'platform',residentKey:'required',userVerification:'required'},timeout:60000,attestation:'none',extensions:{prf:{eval:{first:salt}}}}});if(!cred||!isCurrent(t)||!key)return;let k;const res=cred.getClientExtensionResults();if(res.prf?.results?.first)k=await faceKey(res);else{if(!res.prf?.enabled)throw Error('PRF unsupported');const a=await navigator.credentials.get({publicKey:{challenge:rand(32),allowCredentials:[{type:'public-key',id:cred.rawId}],userVerification:'required',timeout:60000,extensions:{prf:{eval:{first:salt}}}}});k=await faceKey(a?.getClientExtensionResults());}const face={id:b64(cred.rawId),salt:b64(salt),...await seal(k,raw,'PN1-passkey')};if(!isCurrent(t)||!key)return;write({...env,face});render();msg('패스키 등록 완료');}finally{raw.fill(0);}});}
async function faceUnlock(automatic=false){
 if(busy||!env?.face||key||document.hidden)return;
 autoPending=false;
 const controller=new AbortController();faceController=controller;
 const deadline=setTimeout(()=>controller.abort(),65000);
 try{await run(async t=>{const f=env?.face;if(!f)return;try{
 const a=await navigator.credentials.get({signal:controller.signal,publicKey:{challenge:rand(32),allowCredentials:[{type:'public-key',id:un64(f.id)}],userVerification:'required',timeout:60000,extensions:{prf:{eval:{first:un64(f.salt)}}}}});
 if(controller.signal.aborted||!a||b64(a.rawId)!==f.id)throw Error('credential');
 const raw=await unseal(await faceKey(a.getClientExtensionResults()),f,'PN1-passkey');try{const d=await decryptVault(env,raw);if(controller.signal.aborted||!isCurrent(t))return;key=raw.slice();data=d;resetUI();await resumeDraft(t);if(isCurrent(t))render();}finally{raw.fill(0);}
 }catch(e){if(!automatic&&!controller.signal.aborted)throw e;}});}finally{clearTimeout(deadline);if(faceController===controller)faceController=null;}
}
function autoFace(){if(autoPending&&!busy&&!key&&env?.face&&!document.hidden&&window.PublicKeyCredential&&navigator.credentials){autoPending=false;faceUnlock(true);}}
function downloadBackup(blob){const url=URL.createObjectURL(blob),a=el('a');a.href=url;a.download='Password-Note-'+new Date().toISOString().replace(/[:.]/g,'-')+'.pnote';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);msg('파일 앱에 백업을 저장하세요.');}
function backupSection(p){add(p,el('h2','백업 / 복원'));try{const last=localStorage.getItem('password-note-last-backup-created');if(last)add(p,el('p','마지막 백업 파일 생성: '+new Date(last).toLocaleString('ko-KR')+' · 파일 앱 저장 여부는 직접 확인하세요.','small'));}catch{}actions(p,button('백업',()=>{backupMode='backup';preparedBackup=null;render();}),button('복원',()=>{backupMode='restore';preparedBackup=null;render();}));if(!backupMode)return;
 const panel=el('div',undefined,'backup-panel');p.append(panel);
 if(backupMode==='backup'){
  if(preparedBackup){add(panel,el('p','암호화 백업 준비 완료. 파일 앱에 저장하세요.','small'),button('파일 저장',()=>{const file=preparedBackup;if(!file)return;try{if(navigator.canShare?.({files:[file]})&&navigator.share){navigator.share({files:[file]}).catch(e=>{if(e.name!=='AbortError')msg('공유 실패 · 다운로드를 사용하세요.');});}else downloadBackup(file);}catch(e){fail(e);}},'primary'),button('다운로드',()=>{if(preparedBackup)downloadBackup(preparedBackup);}));}
  else{const pw=field(panel,'백업 비밀번호 (12자 이상)','','password'),cf=field(panel,'비밀번호 확인','','password');add(panel,button('백업 만들기',()=>run(async t=>{const password=pw.value,confirmation=cf.value;pw.value=cf.value='';if(password.length<12||password!==confirmation){msg('백업 비밀번호를 확인하세요.');return;}const raw=rand(32);try{const d=structuredClone(data),b={format:'password-note-backup',v:1,pw:await wrap(raw,password),data:await seal(await aes(raw),enc.encode(JSON.stringify(d)),'PN1-data')};if(!isCurrent(t)||!key||backupMode!=='backup')return;preparedBackup=new File([JSON.stringify(b)],'Password-Note-'+new Date().toISOString().replace(/[:.]/g,'-')+'.pnote',{type:'application/octet-stream'});try{localStorage.setItem('password-note-last-backup-created',new Date().toISOString());}catch{}render();}finally{raw.fill(0);}}),'primary'));}
 }else{
  const file=field(panel,'백업 파일','','file');file.accept='.pnote,application/octet-stream';const bp=field(panel,'백업 비밀번호 (이전 백업은 당시 앱 비밀번호)','','password');add(panel,button('복원 실행',()=>run(async t=>{const f=file.files[0],password=bp.value;bp.value='';if(!f||f.size>20*1024*1024||!password){msg('백업 파일 및 비밀번호를 확인하세요.');return;}const b=JSON.parse(await f.text());if(b.format!=='password-note-backup'||b.v!==1)throw Error('backup');const raw=await unwrap(b.pw,password);let d;try{d=await decryptVault(b,raw);}finally{raw.fill(0);}if(!isCurrent(t)||!key||!confirm('현재 데이터를 백업 내용으로 교체할까요?'))return;const packet=await seal(await aes(key),enc.encode(JSON.stringify(d)),'PN1-data');if(!isCurrent(t)||!key)return;const next={...env,data:packet};delete next.draft;write(next);++draftSerial;data=d;resetUI();render();msg('복원 완료');}),'primary'));
 }add(panel,button('닫기',()=>{backupMode='';preparedBackup=null;render();}));}
function settings(){const p=el('section',undefined,'panel');add(p,el('h2','보안'),el('p',`패스키 / Face ID: ${env.face?'등록됨':'미등록'}`),el('p','기기와 브라우저가 PRF를 지원해야 합니다. 기기 암호 인증이 사용될 수도 있습니다.','small'),button(env.face?'패스키 해제':'패스키 등록',()=>{if(env.face){run(async t=>{if(!isCurrent(t)||!key)return;const next={...env};delete next.face;write(next);render();msg('패스키 연결 해제');});}else faceEnable();}));p.append(el('hr'));const change=el('details',undefined,'password-change');change.append(el('summary','앱 비밀번호 변경'));p.append(change);add(change,el('p','4자리 숫자는 오프라인 대입 공격에 취약합니다. 테스트용으로만 사용하세요. 실제 데이터에는 12자 이상 고유 암호를 권장합니다.','small'));const old=field(change,'현재 비밀번호','','password'),nw=field(change,'새 비밀번호 (4자 이상)','','password'),cf=field(change,'새 비밀번호 확인','','password');add(change,button('비밀번호 변경',()=>run(async t=>{const a=old.value,b=nw.value,c=cf.value;old.value=nw.value=cf.value='';if(b.length<4||b!==c){msg('새 비밀번호는 4자 이상이며 확인값과 같아야 합니다.');return;}const raw=await unwrap(env.pw,a);try{const pw=await wrap(raw,b);if(!isCurrent(t)||!key)return;write({...env,pw});render();msg('변경 완료');}finally{raw.fill(0);}})));p.append(el('hr'));backupSection(p);p.append(el('hr'));add(p,button('업데이트',manualUpdate),el('p','수동 업데이트 · 배포 내용을 확인하고 백업한 뒤 실행하세요. 저장 공간 유지는 앱 실행 시 자동 요청됩니다. 브라우저 데이터 삭제나 iOS 저장 공간 관리에 대비해 정기 백업하세요.','small'));return p;}
function searchResults(host){host.replaceChildren();const q=search.trim().toLocaleLowerCase();if(!q){host.append(el('p','Title, Account, 메모 또는 금융 항목 이름을 검색하세요.','small'));return;}let count=0;const duplicates=duplicateIds(data.accounts);for(const [kind,items] of [['Account',data.accounts],['Financial',data.financial]]){const hits=items.filter(o=>[o.title,o.account||'',o.memo,...(o.fields||[]).flatMap(f=>[f.name||'',f.account||''])].some(v=>v.toLocaleLowerCase().includes(q))).sort((a,b)=>a.title.localeCompare(b.title,'ko',{sensitivity:'base'}));if(!hits.length)continue;host.append(el('h2',kind));const sheet=el('div',undefined,'sheet');for(const o of hits){count++;const a=kind==='Account'?o.account:(o.fields.find(f=>f.kind==='login')?.account||'');const b=button('',()=>{searchMode=false;search='';tab=kind;opened.clear();opened.add(o.id);revealed.clear();notes.clear();history.clear();editor=null;render();},'table-row');add(b,el('span',o.title,kind==='Account'&&duplicates.has(o.id)?'duplicate-title':''),el('span',a||'—'),el('span','▸'));sheet.append(add(el('div',undefined,'entry'),b));}host.append(sheet);}if(!count)host.append(el('p','검색 결과가 없습니다.','empty'));}
function render(){if(editor&&draftFields&&!editor.draftValues)editor.draftValues=draftValues();draftFields=null;root.replaceChildren();if(!key||!data){unlockView();return;}const header=el('header');add(header,add(el('div',undefined,'brand'),el('h1','Password Note'),el('div','v1.0.4','brand-version')),button(searchMode?'닫기':'검색',()=>{if(busy||!leaveEditor())return;searchMode=!searchMode;search='';editor=null;backupMode='';preparedBackup=null;revealed.clear();history.clear();render();}));root.append(header);if(searchMode){const inp=el('input');inp.type='search';inp.placeholder='Title / Account / 메모 검색';inp.value=search;inp.autocomplete='off';directInput(inp);const host=el('div');inp.addEventListener('input',()=>{search=inp.value;searchResults(host);});root.append(inp,host);searchResults(host);}else{const tabs=el('nav',undefined,'tabs');for(const n of ['Account','Financial','Settings'])tabs.append(button(n,()=>{if(busy||!leaveEditor())return;tab=n;search='';opened.clear();revealed.clear();notes.clear();history.clear();editor=null;backupMode='';preparedBackup=null;render();},tab===n?'active':''));root.append(tabs);if(tab==='Settings')root.append(settings());else{const bar=el('div',undefined,'toolbar');add(bar,button('+ Add',()=>edit({type:tab==='Account'?'account':'financial'}),'primary'));root.append(bar);if(editor)root.append(editorView());const list=el('div');entryList(list);root.append(list);}}}
// Keep the currently approved app shell. Browser-managed worker checks cannot be disabled.
const APP_VERSION='1.0.4';
let checkingStorage=false,updating=false;
async function maintainStorage(){
 if(checkingStorage||document.hidden)return;
 checkingStorage=true;
 try{const s=navigator.storage;if(s?.persisted&&s?.persist&&!(await s.persisted()))await s.persist();}catch{}finally{checkingStorage=false;}
}
function workerMessage(worker,type){return new Promise((resolve,reject)=>{
 if(!worker){reject(Error('no worker'));return;}
 const ch=new MessageChannel();const timer=setTimeout(()=>{ch.port1.close();reject(Error('timeout'));},45000);
 ch.port1.onmessage=e=>{clearTimeout(timer);ch.port1.close();e.data?.ok?resolve(e.data):reject(Error('worker response'));};
 try{worker.postMessage({type},[ch.port2]);}catch(e){clearTimeout(timer);ch.port1.close();reject(e);}
});}
function waitForInstall(reg){return new Promise((resolve,reject)=>{
 const w=reg.installing;if(!w){resolve();return;}
 const done=()=>{if(['installed','activating','activated','redundant'].includes(w.state)){clearTimeout(timer);w.removeEventListener('statechange',done);w.state==='redundant'?reject(Error('install failed')):resolve();}};
 const timer=setTimeout(()=>{w.removeEventListener('statechange',done);reject(Error('install timeout'));},45000);w.addEventListener('statechange',done);done();
});}
async function manualUpdate(){
 if(updating||busy)return;
 if(!navigator.onLine){msg('인터넷에 연결한 후 업데이트하세요.');return;}
 if(!('serviceWorker'in navigator)){msg('업데이트 기능을 지원하지 않는 환경입니다.');return;}
 if(!confirm('GitHub의 배포 내용을 직접 확인하고 백업하셨나요? 업데이트를 확인할까요?'))return;
 updating=true;const t=epoch;
 try{
  const reg=await navigator.serviceWorker.getRegistration();if(!reg)throw Error('registration');
  msg('업데이트 확인 중');await reg.update();await waitForInstall(reg);
  const worker=reg.waiting||reg.active;const status=await workerMessage(worker,'PN_STATUS');
  if(!isCurrent(t)||!key)return;
  if(status.version===APP_VERSION&&status.approved===APP_VERSION){msg('현재 최신 버전입니다.');return;}
  if(!confirm('배포 버전 v'+status.version+'을 적용할까요? 앱이 다시 잠깁니다.'))return;
  if(!isCurrent(t)||!key)return;
  // Lock before allowing the release switch; never send data or keys to the worker.
  lock(false);autoPending=false;
  await workerMessage(worker,'PN_APPLY');location.reload();
 }catch(e){msg('업데이트 실패 · 기존 앱을 유지합니다. 연결 및 배포를 확인하세요.');}
 finally{updating=false;}
}
function boot(){
 if(!isSecureContext||!crypto.subtle){root.textContent='HTTPS 보안 연결에서 실행하세요.';return;}
 try{env=read();render();}catch(e){root.textContent='저장 데이터를 읽을 수 없습니다. 브라우저 데이터를 삭제하지 말고 백업을 확인하세요.';return;}
 document.addEventListener('visibilitychange',()=>{if(document.hidden){if(key)lock();else if(!busy)autoPending=true;}else{maintainStorage();autoFace();}});
 window.addEventListener('pagehide',()=>{if(key)lock();});
 window.addEventListener('storage',e=>{if(e.key===STORE){++draftSerial;editor=null;draftFields=null;lock(false);location.reload();}});
 if('serviceWorker'in navigator){
  // Only register on initial setup; never call update automatically on launch/resume/online.
  navigator.serviceWorker.getRegistration().then(reg=>{if(!reg&&navigator.onLine)return navigator.serviceWorker.register('./sw.js',{updateViaCache:'none'});}).catch(()=>msg('오프라인 준비 실패 · 연결 상태 확인'));
 }
 maintainStorage();autoFace();
}boot();
