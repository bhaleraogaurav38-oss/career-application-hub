"use strict";
(() => {
 const $=id=>document.getElementById(id), te=new TextEncoder(), td=new TextDecoder();
 const STATE_KEY="career-hub-vault:v1:encrypted-state", DASH_AAD=te.encode("career-hub-v1:dashboard"), STATE_AAD=te.encode("career-hub-v1:local-state");
 const IDLE=15*60*1000;
 let derived=null, latest="", currentFrame=null, timer=null, queue=Promise.resolve(), lastInteraction=Date.now(), locked=true, remembered=null;
 const b64bytes=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
 const to64=bytes=>{let result="";for(let i=0;i<bytes.length;i+=0x8000)result+=String.fromCharCode(...bytes.subarray(i,i+0x8000));return btoa(result)};
 const error=s=>{$("error").textContent=s};
 const status=(s,warn=false)=>{$("storage-status").textContent=s;$("storage-status").classList.toggle("warning",warn)};
 const derive=async(pass,salt)=>{
   const base=await crypto.subtle.importKey("raw",te.encode(pass),"PBKDF2",false,["deriveKey"]);
   return crypto.subtle.deriveKey({name:"PBKDF2",hash:"SHA-256",salt,iterations:600000},base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
 };
 async function decodePayload(pass){
   const response=await fetch("vault.txt",{cache:"no-store",credentials:"omit",referrerPolicy:"no-referrer"});
   if(!response.ok)throw new Error("payload unavailable");
   const bytes=b64bytes((await response.text()).trim());
   if(td.decode(bytes.slice(0,4))!=="CHV1"||bytes.length<52)throw new Error("payload invalid");
   const salt=bytes.slice(4,20), iv=bytes.slice(20,32);
   const key=await derive(pass,salt);
   let clear;
   try{clear=await crypto.subtle.decrypt({name:"AES-GCM",iv,additionalData:DASH_AAD},key,bytes.slice(32))}
   catch{throw new Error("wrong key")}
   const stream=new Blob([clear]).stream().pipeThrough(new DecompressionStream("gzip"));
   const markup=await new Response(stream).text();
   if(!markup.startsWith("<!DOCTYPE html>"))throw new Error("invalid document");
   return {key,markup};
 }
 async function getState(key){
   let raw;
   try{raw=localStorage.getItem(STATE_KEY)}catch{status("Browser storage unavailable — export backups",true);return ""}
   if(!raw)return "";
   try{
     const parsed=JSON.parse(raw), iv=b64bytes(parsed.iv), data=b64bytes(parsed.data);
     if(parsed.version!==1||iv.length!==12)throw new Error("invalid state");
     return td.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv,additionalData:STATE_AAD},key,data));
   }catch{throw new Error("saved data unavailable")}
 }
 function touch(){lastInteraction=Date.now()}
 function save(value){
   if(locked||!derived)return;
   latest=String(value);
   const payload=latest,key=derived;
   status("Saving encrypted changes…");
   queue=queue.catch(()=>{}).then(async()=>{
     try{
       const iv=crypto.getRandomValues(new Uint8Array(12));
       const cipher=await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:STATE_AAD},key,te.encode(payload));
       const serialized=JSON.stringify({version:1,iv:to64(iv),data:to64(new Uint8Array(cipher))});
       localStorage.setItem(STATE_KEY,serialized);
       status("Encrypted changes saved");
     }catch{status("Storage failed — export a backup",true)}
   });
 }
 async function lock(){
   if(locked)return;
   locked=true;
   $("unlock").disabled=true;
   clearInterval(timer);timer=null;
   $("unlocked").hidden=true;
   // Destroy the decrypted document and clear the JS references before returning to lock screen.
   const old=$("dashboard"), fresh=old.cloneNode(false);
   fresh.removeAttribute("srcdoc");old.replaceWith(fresh);
   currentFrame=null;derived=null;latest="";window.CareerVault=undefined;
   $("locked").hidden=false;$("unlock-key").value="";$("unlock-key").type="password";$("reveal").textContent="Show";error("");
   await queue.catch(()=>{});queue=Promise.resolve();$("unlock").disabled=false;$("unlock-key").focus();
 }
 $("reveal").addEventListener("click",()=>{
   const input=$("unlock-key");input.type=input.type==="password"?"text":"password";$("reveal").textContent=input.type==="password"?"Show":"Hide";
 });
 $("lock").addEventListener("click",lock);
 $("unlock-form").addEventListener("submit",async e=>{
   e.preventDefault();
   const pass=$("unlock-key").value.trim();
   if(!pass){error("Enter your unlock key.");return}
   if(!isSecureContext||!crypto.subtle||typeof DecompressionStream==="undefined"){error("Open this HTTPS website in a current Chrome or Edge browser.");return}
   $("unlock").disabled=true;$("unlock").textContent="Decrypting…";error("");
   try{
     const result=await decodePayload(pass);
     const existing=await getState(result.key);
     // Never persist the key or decrypted HTML. Only authenticated ciphertext is stored.
     derived=result.key;latest=existing;locked=false;touch();
     window.CareerVault=Object.freeze({load:()=>latest,save,touch});
     currentFrame=$("dashboard");currentFrame.srcdoc=result.markup;
     $("unlock-key").value=""; $("unlock-key").type="password"; $("reveal").textContent="Show";
     $("locked").hidden=true; $("unlocked").hidden=false;
     timer=setInterval(()=>{if(Date.now()-lastInteraction>=IDLE)void lock()},10000);
   }catch(err){
     derived=null;latest="";locked=true;window.CareerVault=undefined;
     error(err.message==="wrong key"?"Unlock failed. Check the full key and try again.":err.message==="saved data unavailable"?"Your saved encrypted browser data could not be unlocked. Open a private window to recover the original dashboard; preserve any existing backup.":"The encrypted dashboard could not be loaded. Check that the website is fully deployed and try again.");
   }finally{$("unlock").disabled=false;$("unlock").textContent="Unlock dashboard"}
 });
 document.addEventListener("keydown",touch);document.addEventListener("pointerdown",touch,{passive:true});
})();
