const fs=require('fs'),path=require('path'),vm=require('vm'),assert=require('assert');
const code=fs.readFileSync(path.join(__dirname,'../app/static/js/session-activity.js'),'utf8');
function fixture(status=200){
 let now=0,calls=0,expired=0,timer,deadline=900000;
 const documentEvents={},windowEvents={},config={user:'admin',csrfToken:'test-token',timeoutMs:900000};
 const document={visibilityState:'visible',getElementById:()=>({textContent:JSON.stringify(config)}),addEventListener:(name,fn,options)=>{documentEvents[name]=fn;if(name==='scroll')assert.equal(options.capture,true)}};
 const window={addEventListener:(name,fn)=>windowEvents[name]=fn,dispatchEvent:()=>{},showSessionExpiredModal:()=>expired++};
 const context={document,window,Date:{now:()=>now},Event:function(type){this.type=type},localStorage:{setItem:()=>{}},setInterval:fn=>(timer=fn,1),clearInterval:()=>{timer=null},fetch:async(url,options)=>{
   calls++;assert.equal(url,'/api/session/keepalive');assert.equal(options.method,'POST');assert.equal(options.headers['X-CSRF-Token'],'test-token');
   const currentStatus=now>=deadline?401:status;if(currentStatus===200)deadline=now+900000;
   return {status:currentStatus,ok:currentStatus===200,redirected:false};
 }};
 vm.runInNewContext(code,context);
 async function tick(ms){const end=now+ms;while(now<end){now=Math.min(end,now+10000);if(timer)timer();await Promise.resolve();await Promise.resolve()}}
 async function activity(name='input',trusted=true){documentEvents[name]({isTrusted:trusted});await Promise.resolve();await Promise.resolve()}
 return{tick,activity,documentEvents,windowEvents,get now(){return now},get calls(){return calls},get expired(){return expired},get deadline(){return deadline}};
}
(async()=>{
 let f=fixture();for(let i=0;i<40;i++){await f.tick(30000);await f.activity()}assert.equal(f.expired,0);assert(f.calls>=19&&f.calls<=20);assert(f.deadline>f.now);
 // Trailing refresh after the last action prevents expiry just before 15 idle minutes.
 await f.tick(880000);assert.equal(f.expired,0);assert(f.deadline>f.now);await f.activity('scroll');assert.equal(f.expired,0);await f.tick(900000);assert.equal(f.expired,1);const calls=f.calls;await f.activity();await f.tick(60000);assert.equal(f.calls,calls);
 f=fixture();await f.tick(900000);assert.equal(f.calls,0);assert.equal(f.expired,1);
 f=fixture();await f.tick(60000);await f.activity('input',false);assert.equal(f.calls,0);await f.activity('input');assert.equal(f.calls,1);for(let i=0;i<100;i++)await f.activity('pointermove');assert.equal(f.calls,1);
 f=fixture(401);await f.tick(60000);await f.activity();assert.equal(f.expired,1);await f.activity();assert.equal(f.calls,1);
 f=fixture();await f.tick(800000);f.windowEvents.storage({key:'pv_session_activity:admin',newValue:String(f.now)});await f.tick(200000);assert.equal(f.expired,0);
 console.log('PASS: active typing past 15 minutes, trailing refresh, idle expiry, throttling, capture scroll, trusted events, no revival, shared tab activity');
})().catch(e=>{console.error(e);process.exit(1)});
