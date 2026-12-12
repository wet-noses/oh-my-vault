'use strict';
const $=id=>document.getElementById(id);
const text=(id,value)=>{$(id).textContent=value};
const icon=(id,name)=>$(id).setAttribute('href','#'+name);
let token=location.hash.slice(1);
if(token){
  history.replaceState(null,'','/');
  try{sessionStorage.setItem('omvSession',token)}catch{}
}else{
  try{token=sessionStorage.getItem('omvSession')}catch{}
}
let enc=true,file=null,success=false,busy=false,ready=false,ending=false,picking=false;
let fingerprint='',result='',timer,toastTimer,stopping=false,detecting=0;
function waves(){
  for(let i=0;i<36;i++){
    const p=document.createElementNS('http://www.w3.org/2000/svg','path');
    p.setAttribute('d',`M${108+i*3.1} -12 C ${278+i*3.1} 12 ${148+i*3.6} 102 ${292+i*2.7} 132 S ${305+i*4} 219 405 ${228-i*1.6}`);
    p.setAttribute('fill','none');p.setAttribute('stroke','#87edc1');
    p.setAttribute('stroke-width','.95');p.setAttribute('opacity',String(0.13+i*0.005));
    $('waves').append(p);
  }
}
function message(s){
  text('error',s);$('error').hidden=!s;
}
function toast(s){
  clearTimeout(toastTimer);text('toast',s);$('toast').hidden=false;
  toastTimer=setTimeout(()=>{$('toast').hidden=true},2600)
}
async function request(path,headers={},body=null){
  const res=await fetch('/'+path,{method:'POST',headers:{'X-OMV-Session':token||'',...headers},body,cache:'no-store',credentials:'omit',redirect:'error'});
  if(!res.ok){
    if(res.status===403)throw Error('Сеанс недоступен. Откройте Oh My Vault заново.');
    throw Error((await res.text()).trim()||'Не удалось выполнить операцию.')
  }
  return res.json()
}
function reason(e){return e instanceof TypeError?'Нет связи с приложением. Откройте Oh My Vault заново.':e.message}
function folder(path){
  const normalized=path.replaceAll('\\','/');
  const home=normalized.match(/^(?:[A-Za-z]:)?\/(?:Users|home)\/[^/]+\/(.*)$/);
  const label=home?home[1]:normalized.replace(/^\/Volumes\//,'');
  text('folderName',({Downloads:'Загрузки',Desktop:'Рабочий стол',Documents:'Документы'})[label]||label);
  $('folderName').title=path
}
function bytes(n){
  const unit=Math.min(4,Math.floor(Math.log(Math.max(n,1))/Math.log(1024)));
  return (n/1024**unit).toLocaleString('ru-RU',{maximumFractionDigits:1})+' '+['Б','КиБ','МиБ','ГиБ','ТиБ'][unit]
}
function guessed(){
  if(!file)return '';
  if(enc)return file.name+'.omvpq';
  return /\.omvpq$/i.test(file.name)?file.name.slice(0,-6)||'Расшифровано':file.name+'.decrypted';
}
let pendingKey='',keyBusy=false,keyRevision=0;
function displayKey(id,warning=''){
  fingerprint=id;
  text('keyHeading',id?'OMV PQ':'Ключ не добавлен');
  text('digest',id||'Ключ не добавлен');
  text('currentDigest',id);
  $('activeKey').hidden=!id;
  $('fingerprint').hidden=!id;
  $('manage').hidden=!id;
  $('addKey').hidden=!!id;
  text('keyWarning',warning);
  $('keyWarning').hidden=!warning;
  text('finger',id?id.slice(0,4)+' '+id.slice(4,8)+' … '+id.slice(-8,-4)+' '+id.slice(-4):'');
}
function keyStatus(msg='',error=false){
  text('keyStatus',msg);
  $('keyStatus').hidden=!msg;
  $('keyStatus').classList.toggle('bad',error)
}
function keyLock(lock){
  keyBusy=lock;
  for(const id of ['keyFile','keyDevice','keyConfirm','keyBack','keyClose','removeKey','downloadKey'])$(id).disabled=lock
}
function keyMenu(){
  pendingKey='';
  text('keyTitle',fingerprint?'Управление ключом':'Добавить ключ');
  $('keySources').hidden=false;
  $('keyReview').hidden=true;
  keyStatus()
}
function openKeys(){
  if(!ready||busy||picking||ending||keyBusy)return;
  keyMenu();
  if(!$('keys').open)$('keys').showModal()
}
function reviewKey(id,remove=false){
  pendingKey=remove?'':id;
  $('keySources').hidden=true;
  $('keyReview').hidden=false;
  text('keyTitle',remove?'Удалить ключ?':'Проверьте отпечаток');
  text('keyInfo',remove?'Удалится только копия открытого ключа на этом компьютере. Файл .pub, ключи на плате и зашифрованные файлы сохранятся.':'Сверьте отпечаток с доверенной копией. Для расшифровки новых файлов понадобится плата с соответствующим приватным ключом.');
  text('newDigest',id);
  text('keyConfirm',remove?'Удалить с компьютера':fingerprint?'Заменить ключ':'Подтвердить ключ');
  $('keyConfirm').classList.toggle('destructive',remove);
  keyStatus()
}
async function previewKey(f){
  if(keyBusy)return;
  keyMenu();
  if(f&&f.size!==1249){keyStatus('Выберите открытый ключ OMV PQ размером 1249 байт. Ключи GnuPG и SSH не подходят.',true);return}
  keyLock(true);
  keyStatus(f?'Проверяем файл…':'Введите пользовательский PIN OpenPGP на плате. Для отмены закройте запрос на её экране.');
  try{
    const id=f?await request('key/preview',{'Content-Type':'application/octet-stream'},f):await request('key/device');
    if(id===fingerprint)keyStatus('Этот ключ уже добавлен. Отпечатки совпадают.');
    else reviewKey(id)
  }catch(e){keyStatus(reason(e),true)}
  finally{keyLock(false)}
}
$('manage').onclick=$('addKey').onclick=openKeys;
$('keyClose').onclick=()=>$('keys').close();
$('keys').oncancel=e=>{if(keyBusy)e.preventDefault()};
$('keyBack').onclick=keyMenu;
$('keyFile').onclick=()=>$('keyPicker').click();
$('keyPicker').onchange=()=>{
  const f=$('keyPicker').files[0];
  $('keyPicker').value='';
  if(f)previewKey(f)
};
$('keyDevice').onclick=()=>previewKey(null);
$('removeKey').onclick=()=>reviewKey(fingerprint,true);
$('keyConfirm').onclick=async()=>{
  if(keyBusy)return;
  keyLock(true);
  const old=fingerprint;
  try{
    const id=await request(pendingKey?'key/save':'key/remove',{'X-OMV-Current':old,'X-OMV-Key':pendingKey});
    keyRevision++;
    displayKey(id);
    $('keys').close();
    if(old&&enc)clearFile();
    message('');render();
    toast(!id?'Ключ удалён с компьютера':old?'Ключ заменён':'Ключ добавлен')
  }catch(e){keyStatus(reason(e),true)}
  finally{keyLock(false)}
};
$('downloadKey').onclick=async()=>{
  keyLock(true);
  try{
    const data=await request('key/export',{'X-OMV-Current':fingerprint});
    const uri=URL.createObjectURL(new Blob([Uint8Array.from(atob(data),c=>c.charCodeAt(0))],{type:'application/octet-stream'}));
    const a=document.createElement('a');
    a.href=uri;a.download='board.pub';$('keys').append(a);a.click();a.remove();
    setTimeout(()=>URL.revokeObjectURL(uri),15000)
  }catch(e){keyStatus(reason(e),true)}
  finally{keyLock(false)}
};
function render(){
  const blocked=busy||picking||!ready||ending;
  for(const id of ['encrypt','decrypt','browse','choose','remove','reveal','manage','addKey'])$(id).disabled=blocked;
  $('quit').disabled=blocked;
  $('copy').disabled=!fingerprint;
  $('encrypt').setAttribute('aria-pressed',String(enc));
  $('decrypt').setAttribute('aria-pressed',String(!enc));
  $('browse').hidden=!!file;
  $('selected').hidden=!file;
  $('remove').hidden=busy||success;
  $('reveal').hidden=!success;
  $('selected').classList.toggle('success',success);
  icon('artMode',enc?'lock':'unlock');
  text('hintTitle',enc?'Плата не нужна':'Подключите плату по USB');
  text('hint',enc?'Для шифрования достаточно открытого ключа. Плата понадобится при расшифровке.':'На запрос PQ unlock введите пользовательский PIN OpenPGP на экране платы.');
  text('format',enc?'Вы получите отдельный файл с расширением .omvpq.':'Файл .omvpq останется на месте. Если имя занято, к копии добавится номер.');
  if(enc&&!fingerprint){
    text('hintTitle','Сначала добавьте ключ');
    text('hint','Выберите файл .pub или считайте открытый ключ с платы. Он сохранится в вашем профиле.');
  }
  if(file){
    text('filename',success?result:file.name);
    $('filename').title=success?result:file.name;
    text('meta',success?(enc?'Файл зашифрован':'Файл расшифрован'):bytes(file.size));
    icon('fileIcon',success?'ok':busy?(enc?'lock':'unlock'):'file');
    if(!busy){
      text('caption',success?'':'Результат — '+guessed());
      $('bar').hidden=true
    }
  }
  $('action').disabled=busy?stopping:blocked||!file;
  $('action').classList.toggle('busy',busy);
  icon('actionIcon',busy?'x':success?'file':file&&enc&&!fingerprint?'key':enc?'lock':'unlock');
  text('actionText',busy?(stopping?'Отменяем…':'Отменить'):success?'Выбрать другой файл':file&&enc&&!fingerprint?'Добавить ключ':enc?'Зашифровать файл':'Расшифровать файл');
}
function progress(s){
  if(!busy||s.stage==='idle')return;
  const pin=s.stage==='pin',saving=s.stage==='saving';
  if(saving)$('action').disabled=true;
  const percent=s.total?Math.min(99,Math.floor(s.done*100/s.total)):0;
  $('bar').hidden=pin;
  if(saving)$('bar').removeAttribute('value');
  else $('bar').value=percent;
  text('caption',pin?(stopping?'Отмените ввод PIN на плате':'Введите PIN OpenPGP на плате'):saving?'Сохраняем файл…':(enc?'Шифрование':'Расшифровка')+' · '+percent+' %')
}
async function poll(){
  clearTimeout(timer);
  if(ending)return;
  try{
    const generation=keyRevision;
    const s=await request('state');
    if(ending)return;
    $('device').classList.toggle('on',s.device);
    text('connected',s.device?'Плата подключена':'Плата не подключена');
    if(generation===keyRevision && !keyBusy && (!ready||s.key!==fingerprint||s.keyWarning)){
      if(ready&&s.key!==fingerprint){
        if($('keys').open)$('keys').close();
        if(enc&&!busy)clearFile();
        toast('Открытый ключ изменился. Проверьте отпечаток.')
      }
      displayKey(s.key,s.keyWarning);
      render()
    }
    folder(s.folder);
    if(!ready){ready=true;message('');render()}
    progress(s)
  }catch(e){
    if(!ending&&!busy){ready=false;message(reason(e));render()}
  }finally{if(!ending){clearTimeout(timer);timer=setTimeout(poll,busy?450:5000)}}
}
function clearFile(){
  file=null;result='';success=false;$('picker').value='';message('');render()
}
function mode(next){
  if(busy||picking||!ready)return;
  if(next!==enc){enc=next;clearFile()}
}
async function select(files){
  if(!ready||busy||picking||ending)return;
  if(files.length!==1){message('Выберите один файл.');return}
  const f=files[0],ticket=++detecting;
  if($('keys').open||/\.pub$/i.test(f.name)){
    if(keyBusy)return;
    openKeys();await previewKey(f);return
  }
  try{
    const prefix=await f.slice(0,8).text();
    if(ticket!==detecting||busy||picking||ending)return;
    if(prefix==='OMVPQ001'){
      if(enc)toast('Распознан OMV PQ. Включена расшифровка.');
      enc=false
    }else if(!enc||/\.omvpq$/i.test(f.name)){
      clearFile();message('Для расшифровки нужен файл OMV PQ. Проверьте формат или переключитесь на шифрование.');return
    }
    success=false;file=f;message('');render()
  }catch{message('Не удалось прочитать файл. Перетащите один обычный файл из папки.')}
}
$('encrypt').onclick=()=>mode(true);
$('decrypt').onclick=()=>mode(false);
$('browse').onclick=()=>$('picker').click();
$('picker').onchange=()=>{const files=Array.from($('picker').files);$('picker').value='';if(files.length)select(files)};
$('remove').onclick=clearFile;
document.addEventListener('dragover',e=>{
  e.preventDefault();if(!busy&&ready&&!picking){e.dataTransfer.dropEffect='copy';$('drop').classList.add('drag')}
});
document.addEventListener('dragleave',e=>{if(!e.relatedTarget)$('drop').classList.remove('drag')});
document.addEventListener('drop',e=>{
  e.preventDefault();$('drop').classList.remove('drag');
  if(Array.from(e.dataTransfer.items||[]).some(i=>i.webkitGetAsEntry?.()?.isDirectory)){
    message('Выберите отдельный файл. Папку можно предварительно сжать.');return
  }
  select(e.dataTransfer.files)
});
$('choose').onclick=async()=>{
  picking=true;render();message('');
  try{folder(await request('folder'))}catch(e){message(reason(e))}
  finally{picking=false;render()}
};
$('action').onclick=async()=>{
  if(success){clearFile();$('picker').click();return}
  if(busy){
    stopping=true;render();
    try{await request('cancel')}catch(e){message(reason(e))}
    return
  }
  if(enc&&!fingerprint){openKeys();return}
  if(!file||!ready||picking)return;
  stopping=false;busy=true;message('');render();
  text('caption',enc?'Начинаем шифрование…':'Подключаемся к плате…');
  clearTimeout(timer);timer=setTimeout(poll,230);
  try{
    const data=await request('run',{'Content-Type':'application/octet-stream','X-OMV-Name':encodeURIComponent(file.name),'X-OMV-Key':fingerprint,'X-OMV-Mode':enc?'encrypt':'decrypt'},file);
    result=data.name;folder(data.folder);success=true
  }catch(e){if(stopping)toast('Операция отменена');else message(reason(e))}
  finally{busy=false;stopping=false;render();clearTimeout(timer);timer=setTimeout(poll,2000)}
};
$('copy').onclick=async()=>{
  try{
    await navigator.clipboard.writeText(fingerprint);
    icon('copyIcon','ok');toast('Отпечаток скопирован');
    setTimeout(()=>icon('copyIcon','copy'),1800)
  }catch{$('guide').showModal()}
};
$('reveal').onclick=()=>request('show').catch(e=>message(reason(e)));
$('helpBtn').onclick=()=>$('guide').showModal();
$('close').onclick=()=>$('guide').close();
$('quit').onclick=async()=>{
  if(busy||picking)return;
  ending=true;render();clearTimeout(timer);
  try{
    await request('quit');
    try{sessionStorage.removeItem('omvSession')}catch{}
    $('device').hidden=true;$('helpBtn').hidden=true;
    document.querySelector('main').replaceChildren();
    const h=document.createElement('h1'),p=document.createElement('p');
    h.textContent='Сеанс завершён';p.textContent='Можно закрыть вкладку. Для нового сеанса откройте Oh My Vault на этом компьютере.';
    document.querySelector('main').append(h,p)
  }catch(e){ending=false;message(reason(e));render();poll()}
};
window.addEventListener('beforeunload',event=>{if(busy){event.preventDefault();event.returnValue=''}});
waves();render();poll();
