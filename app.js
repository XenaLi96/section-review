'use strict';
const $=id=>document.getElementById(id);
const VERSION='sr1', DIGEST='75a66b354a897586', names=['match','absent','missing','unknown'];
const texts={match:'已选择对应对象',absent:'未见对应',missing:'疑似漏检',unknown:'无法判定'};
const blocks=Array.from({length:15},(_,n)=>Array.from({length:n?24:20},(_,j)=>'F'+String(n?21+24*(n-1)+j:j+1).padStart(3,'0')));
const counts=a=>Object.keys(a).length, enc=new TextEncoder(), dec=new TextDecoder();
const offline=$('offline')?JSON.parse($('offline').textContent):null;
const all=blocks.flat(), filename=(r,i)=>r+String(i).padStart(2,'0')+'.bin';
let role,secret,storeKey,database={},opened=false,block=0,index=0,fields=[],current=null,raw=[],busy=false;
let zoom=1,offset=[0,0],hover=-1,pointer=null,timer=null,nextBlock=null,saveQueue=Promise.resolve(),reliable=true,loadingId=0;
const cache=new Map();
const saved=()=>({version:VERSION,study:DIGEST,reader:role,formal:opened,answers:database});
const ready=()=>current!==null&&!busy&&!$('app').hidden;
const amount=n=>blocks[n].filter(id=>database[id]).length;
const formalCount=()=>counts(database)-amount(0);
const isDone=n=>amount(n)===blocks[n].length;
const show=(id,on=true)=>$(id).hidden=!on;
const say=(id,txt)=>$(id).textContent=txt;
const opt=(txt,v)=>new Option(txt,String(v));
function warn(t){say('warning',t);show('warning',!!t)}
function begin(){if(ready()&&!document.hidden&&!document.querySelector('dialog[open]'))timer=performance.now()}
let elapsed=0;
function stop(){if(timer!==null)elapsed+=Math.max(0,performance.now()-timer)/1000;timer=null}
function status(s){say('local',s)}
function save(){
  const snap=JSON.stringify(saved());
  status('正在本机保存');
  saveQueue=saveQueue.then(async()=>{
    const nonce=crypto.getRandomValues(new Uint8Array(12));
    const sealed=await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:enc.encode(storeKey)},secret,enc.encode(snap));
    localStorage.setItem(storeKey,JSON.stringify([Array.from(nonce),Array.from(new Uint8Array(sealed))]));
    reliable=true;status('✓ 已保存至本机');
  }).catch(()=>{reliable=false;status('本机未能保存');warn('本机存储不可用，请及时导出答卷，关闭网页前务必备份。')});
}
function validate(obj){
  if(!obj||obj.version!==VERSION||obj.reader!==role||obj.study!==DIGEST||typeof obj.formal!=='boolean'||!obj.answers||Array.isArray(obj.answers)||typeof obj.answers!=='object')throw Error('答卷版本或阅片代号不符。');
  const fresh={};
  for(const [id,a] of Object.entries(obj.answers)){
    if(!all.includes(id)||!a||!names.includes(a.status)||!Number.isFinite(a.seconds)||a.seconds<0||!Number.isSafeInteger(a.choice)||(a.status==='match'?a.choice<1:a.choice!==0))throw Error('答卷格式有误。');
    fresh[id]={status:a.status,choice:a.choice,seconds:a.seconds};
  }
  if(!obj.formal&&Object.keys(fresh).some(id=>!blocks[0].includes(id)))throw Error('答卷阶段有误。');
  if(obj.formal&&!blocks[0].every(id=>fresh[id]))throw Error('试标答卷不完整。');
  return fresh;
}
async function getBlock(n){
  if(cache.has(n))return cache.get(n);
  const file=filename(role,n);
  let bytes;
  if(offline)bytes=Uint8Array.from(atob(offline[n]),ch=>ch.charCodeAt(0));
  else{
    const res=await fetch('data/'+file,{credentials:'omit',referrerPolicy:'no-referrer'});
    if(!res.ok)throw Error('任务暂时无法加载，请稍后重试。');
    bytes=new Uint8Array(await res.arrayBuffer());
  }
  const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.slice(0,12),additionalData:enc.encode(file)},secret,bytes.slice(12));
  const pkt=JSON.parse(dec.decode(plain));
  if(pkt.v!==VERSION||pkt.role!==role||pkt.digest!==DIGEST||pkt.block!==n||pkt.fields.map(x=>x.id).join()!==blocks[n].join())throw Error('任务版本不符。');
  cache.set(n,pkt.fields);return pkt.fields;
}
async function unlock(){
  const input=$('invite').value.trim().split('#').pop();
  if(!/^[ABCD]\.[a-zA-Z0-9_-]{43}$/.test(input)){say('gateError','链接不完整，请检查是否包含井号后的完整访问码。');return}
  $('enter').disabled=true;say('gateError','');say('enter','正在解锁试标图像…');
  try{
    if(!window.crypto?.subtle)throw Error('请使用支持安全连接的新版浏览器。');
    role=input[0];storeKey=VERSION+'-'+DIGEST+'-'+role;
    const keyBytes=Uint8Array.from(atob(input.slice(2).replace(/-/g,'+').replace(/_/g,'/')+'='),ch=>ch.charCodeAt(0));
    secret=await crypto.subtle.importKey('raw',keyBytes,'AES-GCM',false,['encrypt','decrypt']);
    await getBlock(0);
    let disk;
    try{disk=localStorage.getItem(storeKey)}catch{reliable=false;warn('当前浏览器无法保存，请每组导出答卷。')}
    if(disk){
      try{
        const [iv,body]=JSON.parse(disk);
        const obj=JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:Uint8Array.from(iv),additionalData:enc.encode(storeKey)},secret,Uint8Array.from(body))));
        database=validate(obj);opened=obj.formal;
      }catch{throw Error('本机记录无法读取，请保留原记录，在另一浏览器打开专属链接后导入备份。')}
    }
    show('gate',false);show('export');show('import');show('local');status(reliable?'本机自动保存':'请手动导出');
    say('reader','阅片者 '+role);
    $('invite').value='';
    await resume();
  }catch(err){
    cache.clear();
    say('gateError',err.name==='OperationError'?'无法解锁，请使用组织者分配的完整链接。':err.name==='TypeError'?'无法加载任务，请检查网络后重新打开链接。':err.message)
  }finally{$('enter').disabled=false;say('enter','进入判读 →')}
}
function exportFile(){
  const doc={...saved(),pilotCount:amount(0),studyCount:formalCount()};
  const url=URL.createObjectURL(new Blob([JSON.stringify(doc,null,2)],{type:'application/json'}));
  let a=document.createElement('a');
  a.href=url;a.download=VERSION+'-'+role+'-pilot'+doc.pilotCount+'-study'+doc.studyCount+'.json';
  document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);
}
async function restore(f){
  if(!f||busy)return;
  stop();
  try{
    if(f.size>500000)throw Error('文件过大，请选择导出的 JSON 答卷。');
    const obj=JSON.parse(await f.text()),data=validate(obj);
    for(let n=0;n<15;n++){
      if(!blocks[n].some(k=>data[k]?.choice))continue;
      for(const q of await getBlock(n))if(data[q.id]?.choice>q.pos.length)throw Error('答卷含无效对象编号。');
    }
    const overlap=Object.keys(data).filter(k=>database[k]&&(data[k].status!==database[k].status||data[k].choice!==database[k].choice));
    if(overlap.length&&!confirm('有 '+overlap.length+' 个答案不一致。确认用备份覆盖这些答案？取消会保持本机记录不变。'))return;
    database={...database,...data};opened=opened||obj.formal;
    save();await resume();
  }catch(e){alert(e.name==='SyntaxError'?'无法读取，请导入原始 JSON 文件。':e.message)}
  finally{begin()}
}
function progress(){
  const n=block?formalCount():amount(0),m=block?336:20;
  say('phase',block?'正式判读':'试标');
  say('total','已完成 '+n+' / '+m);
  $('overall').max=m;$('overall').value=n;
  $('batch').replaceChildren(...blocks.slice(0,opened?15:1).map((b,i)=>opt((i?'第 '+i+' 组':'试标')+' · '+amount(i)+'/'+b.length,i)));
  $('batch').value=String(block);
  $('field').replaceChildren(...blocks[block].map((id,j)=>opt(String(j+1).padStart(2,'0')+' / '+blocks[block].length+(database[id]?' ✓':''),j)));
  $('field').value=String(index)
}
function update(){
  if(!current)return;
  const a=database[current.id];
  for(const k of names){$(k).classList.toggle('chosen',a?.status===k);if(k!=='match')$(k).setAttribute('aria-pressed',String(a?.status===k))}
  say('state',a?'已记录 · '+texts[a.status]:'请选择对应对象或下方判断');
  $('next').disabled=!a||busy;
  $('previous').disabled=busy||(block<=1&&index===0);
  $('clear').disabled=!a||busy||(opened&&!block);
  say('next',index===fields.length-1?(block===0?'试标汇总':block===14?'完成判读':'完成本组'):'下一例 →');
  say('hint',a?.status==='match'?'已选中青圈对象':'点击对象中心');
  say('tip',!current.pos.length?'右片未检测到可选对象。若右图空白或视野不足，请选“无法判定”。':'独立判断，不必勉强配对。放大后拖动图像可同步平移。');
  progress();draw()
}
function resetView(){
  zoom=1;offset=[0,0];hover=-1;pointer=null;
  for(const k of ['L','R']){$('bright'+k).value=100;say('val'+k,'100%')}
  draw()
}
async function showField(n,j){
  if(n>0&&!opened)return;
  const ticket=++loadingId;
  stop();busy=true;show('finish',false);show('app');
  if(reliable)warn('');
  if(!current){block=n;index=j;progress()}
  for(const k of ['L','R'])$(k).getContext('2d').clearRect(0,0,845,845);
  say('state','正在加载核图…');$('next').disabled=true;
  try{
    const arr=await getBlock(n),q=arr[j];
    const imgs=await Promise.all([q.l,q.r].map(async data=>{let im=new Image();im.src='data:image/png;base64,'+data;await im.decode();return im}));
    if(ticket!==loadingId)return;
    block=n;index=j;fields=arr;current=q;raw=imgs;elapsed=0;busy=false;
    pointer=null;hover=-1;zoom=1;offset=[0,0];update();begin()
  }catch{
    if(ticket!==loadingId)return;
    busy=false;current=null;warn('加载失败。请检查网络，然后点击“前往未答视野”重试。已保存的答案不会丢失。');
    say('state','尚未加载');$('previous').disabled=true;$('next').disabled=true;$('clear').disabled=true
  }
}
function resume(){
  const n=blocks.findIndex((b,n)=>(opened||!n)&&!isDone(n));
  if(n<0)return finish(opened);
  return showField(n,blocks[n].findIndex(id=>!database[id]))
}
function record(kind,choice=0){
  if(!ready())return;
  stop();const old=database[current.id];
  database[current.id]={status:kind,choice,seconds:Math.round(((old?.seconds||0)+elapsed)*100)/100};
  elapsed=0;save();update();begin()
}
function finish(formal){
  stop();show('app',false);show('finish');show('goFormal',!formal&&!opened);$('ready').checked=false;$('study').disabled=true;
  say('ending','阅片者 '+role+'   /   '+(formal?'正式判读':'独立试标'));
  say('endTitle',formal?'正式判读已完成':'20 例试标已完成');
  say('endDetail',formal?'请导出最终 JSON 答卷，私下发还组织者。答卷包含 20 例试标与 336 例正式判读，平台不会自动提交。':opened?'可导出包含正式进度的答卷，或返回未完成的正式视野。':'请先导出 JSON 文件，私下发给组织者。收到正式开始通知之前，请在这里暂停。');
  say('back',!formal&&opened?'返回正式判读':'回看答案');
  $('back').onclick=()=>!formal&&opened?resume():showField(formal?14:0,formal?23:19)
}
function rest(next=null){
  if(!ready())return;
  stop();nextBlock=next;
  say('restTitle',next?'第 '+block+' 组已完成':'已暂停');
  say('restInfo',next?'本组共 24 例，建议先导出备份。现在可休息，关闭页面后用原链接继续。':'休息期间不计时。继续判读或导出当前进度。');
  say('continue',next?'进入下一组 →':'继续判读 →');$('rest').showModal()
}
function next(){
  if(!ready()||!database[current.id])return;
  if(index+1<fields.length)return showField(block,index+1);
  if(!isDone(block))return showField(block,blocks[block].findIndex(k=>!database[k]));
  if(block===0)return finish(false);
  if(formalCount()===336)return finish(true);
  const n=blocks.findIndex((b,i)=>i>0&&!isDone(i));
  rest(n)
}
function point(p){return p.map((x,i)=>(x-84.5)*zoom+84.5+offset[i])}
function draw(){
  if(!ready())return;
  say('magnify',zoom+'×');$('minus').disabled=zoom===1;$('plus').disabled=zoom===4;
  for(const [side,k] of ['L','R'].entries()){
    let ctx=$(k).getContext('2d');
    ctx.setTransform(5,0,0,5,0,0);ctx.fillStyle='black';ctx.fillRect(0,0,169,169);
    ctx.save();ctx.filter='brightness('+$('bright'+k).value+'%)';
    ctx.drawImage(raw[side],...point([0,0]),169*zoom,169*zoom);ctx.restore();
    function ring(p,r,color,w){
      const [x,y]=point(p);
      ctx.beginPath();ctx.arc(x,y,r,0,Math.PI*2);ctx.strokeStyle='#00131aab';ctx.lineWidth=w+.48;ctx.stroke();ctx.strokeStyle=color;ctx.lineWidth=w;ctx.stroke()
    }
    if(!side)ring(current.target,6.25*zoom,'#ffab37',1);
    else{
      if($('markers').checked){
        for(const p of current.pos){
          const [x,y]=point(p);
          if(x<0||x>169||y<0||y>169)continue;
          ctx.beginPath();ctx.arc(x,y,zoom>1?1.05:.83,0,2*Math.PI);
          ctx.strokeStyle='#00191cdb';ctx.lineWidth=.65;ctx.stroke();
          ctx.fillStyle='#b4f6ffda';ctx.fill()
        }
      }
      if(hover>=0&&current.pos[hover])ring(current.pos[hover],3.1*zoom,'#f6fffc',.56);
      const chosen=database[current.id];
      if(chosen?.status==='match')ring(current.pos[chosen.choice-1],6.25*zoom,'#28f4c5',1.12);
    }
  }
}
function adjust(delta){
  zoom=Math.max(1,Math.min(4,zoom+delta));
  limit();draw()
}
function limit(){
  const boundary=84.5*(zoom-1);
  offset=offset.map(v=>Math.max(-boundary,Math.min(boundary,v)))
}
function coords(e){
  const rect=e.currentTarget.getBoundingClientRect();
  return [(e.clientX-rect.left)*169/rect.width,(e.clientY-rect.top)*169/rect.height]
}
function nearest(x,y){
  let best=-1,d=Math.max(3.5*zoom,5);
  current.pos.forEach((p,j)=>{
    const [px,py]=point(p);
    const dist=Math.hypot(px-x,py-y);
    if(dist<d){d=dist;best=j}
  });
  return best
}
for(const k of ['L','R']){
  $(k).onpointerdown=e=>{
    if(!ready()||!e.isPrimary||e.button!==0)return;
    $(k).setPointerCapture(e.pointerId);
    pointer={p:coords(e),initial:offset.slice(),moved:false,id:e.pointerId}
  };
  $(k).onpointermove=e=>{
    if(!ready()||!e.isPrimary)return;
    const p=coords(e);
    if(pointer&&pointer.id===e.pointerId){
      const delta=p.map((x,j)=>x-pointer.p[j]);
      if(zoom>1&&Math.hypot(...delta)>1.5)pointer.moved=true;
      if(pointer.moved){offset=delta.map((x,j)=>x+pointer.initial[j]);hover=-1;limit();draw()}
    }else if(k==='R'){
      const id=nearest(...p);if(id!==hover){hover=id;draw()}
    }
  };
  $(k).onpointerup=e=>{
    if(!ready()||!pointer||pointer.id!==e.pointerId)return;
    const old=pointer;pointer=null;
    if(k==='R'&&!old.moved){
      const p=coords(e);if(p.some(x=>x<0||x>169))return;
      const id=nearest(...p);
      if(id<0){say('state','未点中可选对象，原记录保留。请靠近小点点击。');return}
      hover=-1;record('match',id+1)
    }
  };
  $(k).onpointerleave=()=>{hover=-1;draw()};
  $(k).onpointercancel=()=>{pointer=null};
  $('bright'+k).oninput=e=>{say('val'+k,e.target.value+'%');draw()}
}
$('minus').onclick=()=>adjust(-1);$('plus').onclick=()=>adjust(1);$('reset').onclick=resetView;
$('markers').onchange=draw;
for(const k of names.slice(1))$(k).onclick=()=>record(k);
$('clear').onclick=()=>{
  if(!ready()||(opened&&!block))return;
  delete database[current.id];save();update()
};
$('batch').onchange=e=>{const n=Number(e.target.value);showField(n,Math.max(0,blocks[n].findIndex(id=>!database[id])))};
$('field').onchange=e=>showField(block,Number(e.target.value));
$('previous').onclick=()=>{if(ready())showField(index?block:block-1,index?index-1:23)};
$('next').onclick=next;$('resume').onclick=()=>{if(!busy)resume()};
$('pause').onclick=()=>rest();
$('continue').onclick=()=>{
  $('rest').close();
  if(nextBlock){const n=nextBlock;nextBlock=null;showField(n,Math.max(0,blocks[n].findIndex(id=>!database[id])))}
  else begin()
};
$('rest').oncancel=e=>{e.preventDefault();$('continue').click()};
$('ready').onchange=e=>$('study').disabled=!e.target.checked;
$('study').onclick=()=>{if($('ready').checked&&isDone(0)){opened=true;save();resume()}};
$('guide').onclick=()=>{stop();$('help').showModal()};$('closeHelp').onclick=()=>$('help').close();$('help').onclose=begin;
for(const k of ['export','saveEnd','restSave'])$(k).onclick=exportFile;
$('import').onclick=()=>$('file').click();
$('file').onchange=()=>{restore($('file').files[0]);$('file').value=''};
$('enter').onclick=unlock;
$('invite').onkeydown=e=>{if(e.key==='Enter'&&!$('enter').disabled)unlock()};
window.addEventListener('hashchange',()=>location.reload());
document.addEventListener('visibilitychange',()=>{if(document.hidden)stop();else begin()});
window.addEventListener('storage',e=>{if(storeKey&&e.key===storeKey&&e.newValue){
  stop();warn('同一任务在另一窗口发生了修改。请先导出备份，关闭多余窗口并刷新，避免覆盖进度。');
  busy=true
}});
if(location.hash.length>1){$('invite').value=location.hash.slice(1);unlock()}
