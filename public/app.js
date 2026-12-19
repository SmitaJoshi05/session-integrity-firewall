'use strict'
const $ = id => document.getElementById(id)
const limit = 25
let token = null, operator = null, panel = 'overview', offset = 0, generation = 0, pendingAction = null
let selected = {}
const definitions = {
  overview: {title:'Overview',description:'Session activity and risk signals across protected requests.'},
  sessions: {title:'Sessions',description:'Inspect session state and expiration.',headers:['Session','Account','Status','Last seen','Expires','Action'],filters:{status:['active','terminated','blocked','expired']}},
  events: {title:'Security events',description:'Investigate recorded protected requests and reauthentication.',headers:['Event / reason','Account','Risk','Decision','Time'],filters:{risk:['low','medium','high','critical'],action:['allow','challenge','block']}},
  alerts: {title:'Alerts',description:'Review suspicious context activity and acknowledge alerts.',headers:['Alert / reason','Account','Severity','Status','Created','Action'],filters:{status:['open','acknowledged']}},
  actions: {title:'Operator activity',description:'Audit changes to roles, sessions and alerts.',headers:['Action','Operator','Target','Details','Time'],filters:{}}
}
const format = value=>value===null||value===undefined?'—':String(value)
const when = value=>value?new Date(value).toLocaleString(undefined,{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}):'—'
const pretty=value=>format(value).replaceAll('_',' ')
function el(tag,text,cls){const node=document.createElement(tag);if(text!==undefined)node.textContent=format(text);if(cls)node.className=cls;return node}
function pill(value){const safe=['low','medium','high','critical','allow','challenge','block','active','terminated','blocked','expired','open','acknowledged'].includes(value)?value:'';return el('span',pretty(value),'pill '+safe)}
function td(row,value){const cell=el('td');cell.append(value instanceof Node?value:document.createTextNode(format(value)));row.append(cell)}
function message(text,error=false){$('notice').textContent=text;$('notice').hidden=!text;$('notice').classList.toggle('error',error)}
function setConnection(ok){$('connection').textContent=ok?'Connected':'Unavailable';$('connection').classList.toggle('offline',!ok)}
async function request(path,options={},bearer=token){
  const headers={...options.headers}
  if(bearer) headers.Authorization='Bearer '+bearer
  if(options.body)headers['Content-Type']='application/json'
  const response=await fetch(path,{...options,headers,cache:'no-store',credentials:'omit'})
  let data
  try{data=await response.json()}catch{data={error:'Unexpected server response'}}
  if(!response.ok)throw Object.assign(new Error(data.error||'Request failed'),{status:response.status})
  return data
}
async function retire(bearer){
  if(!bearer)return true
  try{await request('/auth/logout',{method:'POST'},bearer);return true}catch{return false}
}
function resetConsole(reason=''){
  token=null;operator=null;generation++;pendingAction=null;selected={};offset=0
  if($('confirm-dialog').open)$('confirm-dialog').close()
  $('console').hidden=true;$('login').hidden=false;$('login-error').textContent=reason
  $('recent-rows').replaceChildren();$('detail-rows').replaceChildren();$('trend').replaceChildren();$('risk-distribution').replaceChildren()
  for(const id of ['active-sessions','blocked','challenged','open-alerts'])$(id).textContent='—'
  $('password').value='';$('email').focus()
}
$('login-form').addEventListener('submit',async event=>{
  event.preventDefault();$('login-button').disabled=true;$('login-error').textContent=''
  let candidate
  try{
    const data=await request('/auth/login',{method:'POST',body:JSON.stringify({email:$('email').value,password:$('password').value})},null)
    candidate=data.token
    operator=await request('/api/dashboard/me',{},candidate)
    token=candidate;$('password').value='';$('login').hidden=true;$('console').hidden=false
    $('operator').textContent=operator.username;$('avatar').textContent=operator.username.slice(0,1).toUpperCase();$('role').textContent=operator.role
    selectPanel('overview')
  }catch(err){
    const revoked=await retire(candidate)
    resetConsole((err.status===403?'This account is not authorized for the security console.':err.message)+(!revoked?' Session could not be revoked; it will expire automatically.':''))
  }finally{$('login-button').disabled=false}
})
$('logout').addEventListener('click',async()=>{
  const previous=token
  resetConsole()
  if(!await retire(previous))$('login-error').textContent='Signed out locally. Server revocation could not be confirmed; the token will expire.'
})
function selectPanel(name){
  if(!definitions[name])return
  panel=name;offset=0;selected={}
  document.querySelectorAll('.nav').forEach(button=>{const active=button.dataset.panel===name;button.classList.toggle('active',active);if(active)button.setAttribute('aria-current','page');else button.removeAttribute('aria-current')})
  $('page-title').textContent=definitions[name].title;$('page-description').textContent=definitions[name].description
  $('overview').hidden=name!=='overview';$('detail').hidden=name==='overview'
  if(name!=='overview'){
    $('detail-title').textContent=definitions[name].title;$('detail-subtitle').textContent=definitions[name].description
    $('detail-headers').replaceChildren(...definitions[name].headers.map(h=>el('th',h)))
    $('filters').replaceChildren(...Object.entries(definitions[name].filters).map(([key,values])=>{
      const select=el('select');select.setAttribute('aria-label','Filter '+key)
      select.append(new Option('All '+key,''),...values.map(v=>new Option(pretty(v),v)))
      select.addEventListener('change',()=>{selected[key]=select.value;offset=0;load()})
      return select
    }))
  }
  load()
}
document.querySelectorAll('[data-panel]').forEach(button=>button.addEventListener('click',()=>selectPanel(button.dataset.panel)))
function eventRow(value){
  const row=el('tr'), detail=el('div')
  detail.append(el('div',pretty(value.reason||value.event_type)))
  if(Array.isArray(value.signals)&&value.signals.length){const info=el('small',value.signals.map(s=>pretty(s.code)+' '+format(s.weight)).join(' · '));info.className='event-signals';detail.append(info)}
  td(row,detail);td(row,value.username||'Unknown');const score=el('div');score.append(pill(value.risk_level),document.createTextNode(' '+format(value.risk_score)));td(row,score);td(row,pill(value.action_taken));td(row,when(value.timestamp));return row
}
function actionButton(label,kind,id){
  const button=el('button',label,'action-button'+(kind==='acknowledge'?' ack':''))
  button.addEventListener('click',()=>{
    pendingAction={kind,id}
    $('confirm-title').textContent=kind==='terminate'?'Terminate this session?':'Acknowledge this alert?'
    $('confirm-message').textContent=kind==='terminate'?'The session will lose access on its next protected request. This action is recorded in operator activity.':'This alert will be marked acknowledged. The security event is retained.'
    $('confirm-dialog').showModal()
  })
  return button
}
function sessionRow(value){
  const row=el('tr');const session=el('span',value.session_id.slice(0,8)+'…');session.title=value.session_id
  td(row,session);td(row,value.username);td(row,pill(value.status));td(row,when(value.last_seen));td(row,when(value.expires_at))
  td(row,operator.role==='admin'&&value.status==='active'&&value.session_id!==operator.sessionId?actionButton('Terminate','terminate',value.session_id):'—')
  return row
}
function alertRow(value){
  const row=el('tr');td(row,'#'+value.alert_id+' · '+pretty(value.reason||'Context risk'));td(row,value.username||'Unknown');td(row,pill(value.severity));td(row,pill(value.status));td(row,when(value.created_at))
  td(row,value.status==='open'?actionButton('Acknowledge','acknowledge',value.alert_id):'—');return row
}
function operatorRow(value){
  const row=el('tr');td(row,pretty(value.action));td(row,value.actor||'Local CLI');td(row,value.target_id)
  const details=value.details||{};td(row,details.previous&&details.role?pretty(details.previous)+' → '+pretty(details.role):'—');td(row,when(value.created_at));return row
}
function renderRows(container,items,render,columns){
  if(!items.length){const row=el('tr');const cell=el('td','No matching records','empty');cell.colSpan=columns;row.append(cell);container.replaceChildren(row);return}
  container.replaceChildren(...items.map(render))
}
function progress(value,max,cls,label){const node=el('progress');node.max=Math.max(1,max);node.value=Math.max(0,Number(value)||0);node.className=cls;node.setAttribute('aria-label',label+': '+value);return node}
function renderOverview(data,events){
  $('active-sessions').textContent=data.active_sessions;$('blocked').textContent=data.blocked;$('challenged').textContent=data.challenged;$('open-alerts').textContent=data.open_alerts
  const max=Math.max(1,...data.trend.flatMap(d=>[d.allowed,d.challenged,d.blocked]))
  $('trend').replaceChildren(...data.trend.map(d=>{
    const row=el('div',undefined,'trend-row');row.append(el('span',d.day.slice(5)))
    for(const [key,cls] of [['allowed','green'],['challenged','amber'],['blocked','red']]){
      const group=el('div');group.append(progress(d[key],max,cls,key),el('strong',d[key]));row.append(group)
    }return row
  }))
  const total=['critical','high','medium','low'].reduce((n,key)=>n+Number(data[key]),0)
  $('risk-distribution').replaceChildren(...['critical','high','medium','low'].map(key=>{
    const row=el('div',undefined,'risk-row');const label=el('div',undefined,'risk-label')
    label.append(el('span',key),el('strong',data[key]));row.append(label,progress(data[key],total,key,key));return row
  }))
  renderRows($('recent-rows'),events.items.slice(0,5),eventRow,5)
}
async function load(){
  if(!token)return
  const current=++generation, view=panel
  $('refresh').disabled=true;message('Loading…');$('prev').disabled=true;$('next').disabled=true
  try{
    if(view==='overview'){
      const [data,events]=await Promise.all([request('/api/dashboard/summary'),request('/api/dashboard/events')])
      if(current!==generation)return
      renderOverview(data,events)
    }else{
      const params=new URLSearchParams({offset:String(offset),...selected})
      const data=await request('/api/dashboard/'+view+'?'+params)
      if(current!==generation)return
      renderRows($('detail-rows'),data.items,{sessions:sessionRow,events:eventRow,alerts:alertRow,actions:operatorRow}[view],definitions[view].headers.length)
      $('page-number').textContent='Page '+(offset/limit+1);$('prev').disabled=offset===0;$('next').disabled=!data.hasMore||offset>=10000
    }
    setConnection(true);message('')
  }catch(err){
    if(current!==generation)return
    if(err.status===401||err.status===403){
      const previous=token;resetConsole('Session or dashboard access ended. Please sign in again.')
      await retire(previous)
    }else{setConnection(false);message('Unable to load records: '+err.message,true)}
  }finally{if(current===generation)$('refresh').disabled=false}
}
$('refresh').addEventListener('click',load)
$('prev').addEventListener('click',()=>{offset=Math.max(0,offset-limit);load()})
$('next').addEventListener('click',()=>{offset+=limit;load()})
$('cancel-action').addEventListener('click',()=>{pendingAction=null;$('confirm-dialog').close()})
$('confirm-dialog').addEventListener('cancel',()=>{pendingAction=null})
$('confirm-action').addEventListener('click',async()=>{
  if(!pendingAction)return
  const {kind,id}=pendingAction;pendingAction=null;$('confirm-dialog').close()
  try{
    await request(kind==='terminate'?'/api/dashboard/sessions/'+encodeURIComponent(id)+'/terminate':'/api/dashboard/alerts/'+encodeURIComponent(id)+'/acknowledge',{method:'POST'})
    await load()
    if(token)message('Action completed.')
  }catch(err){message(err.message,true)}
})
