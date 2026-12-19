"use strict";
const fs=require("fs"), vm=require("vm"), path=require("path");
const APP=fs.readFileSync("webroot/app.js","utf8");
const BIG=fs.readFileSync("evidence/apps_list_real_20261219.json","utf8");
function makeEl(){const el={id:"",tagName:"DIV",textContent:"",value:"",checked:false,disabled:false,className:"",dataset:{},children:[],listeners:{},
 addEventListener(ev,fn){(this.listeners[ev]=this.listeners[ev]||[]).push(fn);},
 async fire(ev){for(const fn of (this.listeners[ev]||[]))await fn({target:this});},
 append(...n){this.children.push(...n);},appendChild(n){this.children.push(n);return n;},
 replaceChildren(...n){this.children=[...n];},
 classList:{_s:new Set(),add(c){this._s.add(c);},remove(c){this._s.delete(c);},toggle(c,f){if(f===undefined)f=!this._s.has(c);f?this._s.add(c):this._s.delete(c);},contains(c){return this._s.has(c);}}};return el;}
const els=new Map();
const tabs=["status","apps","settings"].map(p=>{const e=makeEl();e.dataset.page=p;return e;});
const pages=["status","apps","settings"].map(()=>makeEl());
const document={getElementById(id){if(!els.has(id)){const e=makeEl();e.id=id;els.set(id,e);}return els.get(id);},
 createElement(){return makeEl();},querySelectorAll(sel){return sel===".tab"?tabs:sel===".page"?pages:[];}};
let pending=[]; let calls=[];
const win={ksu:{exec(cmd,_o,cbName)=>{calls.push(cmd);pending.push((code,out,err)=>{const fn=win[cbName];if(typeof fn==="function")fn(code,out,err);});}},APP_NAMES:{"com.tencent.mm":"微信"},confirm:()=>true};
win.window=win;
const ctx=vm.createContext({window:win,document,JSON,String,Number,Array,Object,Error,Promise,console,setTimeout,clearTimeout,setInterval:()=>0});
vm.runInContext(APP,ctx,{filename:"app.js"});
const tick=()=>new Promise(r=>setTimeout(r,15));
(async()=>{
 pending.shift()(0,JSON.stringify({ok:true,version:"V3.2",mode:"on",enabled:true,applied:true,latest:true,configRev:17,appliedRevision:17,capabilitiesMissing:false,observerHealthy:true,vpn:{run:"Running"},path:{kind:"TailscaleVPN"},dns:{proof:"Unknown",guard:{desired:true,active:true,verified:true,host:"dns.alidns.com"}},ipv6:{},apps:{desired:2,applied:2},issues:[],link:{leasePhase:"None",controlSupported:false},note:""}),"");
 await tick();
 tabs[1].fire("click");
 await tick();
 pending.shift()(0,JSON.stringify({ok:true,rev:17,enabled:true,abroad:false,dnsGuard:true,dnsGuardHost:"dns.alidns.com",selected:[{package:"com.tencent.mm",user:0,pinnedExit:""},{package:"com.tencent.mobileqq",user:0,pinnedExit:""}]}),"");
 await tick();
 pending.shift()(0,BIG,"");
 await tick();
 console.log("appsHint:",els.get("appsHint").textContent);
 console.log("appsSourceHint:",els.get("appsSourceHint").textContent);
 console.log("selectedChips children:",els.get("selectedChips").children.length, "chips:",els.get("selectedChips").children.map(c=>c.textContent).join(","));
 console.log("appList children:",els.get("appList").children.length);
 console.log("saveBtn disabled:",els.get("btnSaveApps").disabled);
 const last=els.get("appList").children.slice(0,2).map(r=>r.children?.[0]?.children?.map(c=>c.textContent).join(" | "));
 console.log("first rows:",last);
})().catch(e=>{console.error("SCRIPT ERROR:",e);process.exit(1);});
