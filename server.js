const http=require('http'),fs=require('fs'),crypto=require('crypto');
// forgive common paste mistakes: spaces, quotes, and extra path on the Supabase URL
const env=n=>String(process.env[n]||'').trim().replace(/^["']|["']$/g,'').trim();
const KEY=env('PAYSTACK_SECRET_KEY'),SECRET=process.env.LINK_SECRET,EMAIL=env('BUYER_EMAIL'),SK=env('SUPABASE_KEY'),PORT=process.env.PORT||3000;
let SB=env('SUPABASE_URL');if(SB&&!/^https?:\/\//i.test(SB))SB='https://'+SB;try{SB=new URL(SB).origin}catch{}
if(!KEY||!SECRET||!EMAIL||!SB||!SK)throw new Error('Set PAYSTACK_SECRET_KEY, LINK_SECRET, BUYER_EMAIL, SUPABASE_URL and SUPABASE_KEY');
const PRICE={person:300},hits=new Map();
const sign=s=>crypto.createHmac('sha256',SECRET).update(s).digest('base64url');
const api=(path,body)=>fetch('https://api.paystack.co'+path,{method:body?'POST':'GET',headers:{Authorization:'Bearer '+KEY,'Content-Type':'application/json'},body:body&&JSON.stringify(body)}).then(r=>r.json());
const send=(res,code,data,type='application/json')=>{res.writeHead(code,{'Content-Type':type});res.end(type==='application/json'?JSON.stringify(data):data)};
const store=(name,body)=>fetch(SB+'/storage/v1/object/photos/'+name,{method:body?'POST':'GET',headers:{apikey:SK,...(SK.startsWith('eyJ')&&{Authorization:'Bearer '+SK}),...(body&&{'Content-Type':'image/jpeg'})},body});
const key=crypto.createHash('sha256').update(SECRET).digest();
const seal=o=>{const iv=crypto.randomBytes(12),c=crypto.createCipheriv('aes-256-gcm',key,iv),e=Buffer.concat([c.update(JSON.stringify(o)),c.final()]);return Buffer.concat([iv,c.getAuthTag(),e]).toString('base64url')};
const open=t=>{try{const b=Buffer.from(t,'base64url'),d=crypto.createDecipheriv('aes-256-gcm',key,b.subarray(0,12),{authTagLength:16});d.setAuthTag(b.subarray(12,28));return JSON.parse(Buffer.concat([d.update(b.subarray(28)),d.final()]))}catch{return null}};
const hash=v=>sign('answer:'+String(v).toLowerCase().replace(/[^\p{L}\p{N}]/gu,''));
const clip=(v,n)=>String(v||'').trim().slice(0,n);
http.createServer(async(req,res)=>{try{
const u=new URL(req.url,'http://x');
if(req.method==='POST'&&u.pathname==='/api/pay'){
 const ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress).split(',').pop().trim(),now=Date.now();
 const recent=(hits.get(ip)||[]).filter(t=>now-t<600000);
 if(recent.length>=5)return send(res,429,{error:'Too many attempts. Try again in 10 minutes.'});
 hits.set(ip,[...recent,now]);
 let raw='';for await(const c of req){raw+=c;if(raw.length>1500000)return send(res,413,{error:'Too long'})}
 const b=JSON.parse(raw),type='person';
 const card={type,to:clip(b.to,30),from:clip(b.from,30),msg:clip(b.msg,200),design:Number(b.design)||0,frame:Number(b.frame)||0};
 if(!card.to||!card.from||!card.msg)return send(res,400,{error:'Fill in all names and the message.'});
  card.question=clip(b.question,100);
 if(card.question){if(!clip(b.answer,40))return send(res,400,{error:'Add the answer to your secret question.'});card.answer=hash(clip(b.answer,40));}
 card.photos=[];
 for(const x of (Array.isArray(b.photos)?b.photos:[]).slice(0,4)){
  const img=Buffer.from(String(x).split(',')[1]||'','base64');
  if(img[0]!==255||img[1]!==216||img.length>300000)return send(res,400,{error:'A photo could not be used. Choose another.'});
  const name=crypto.randomUUID()+'.jpg';
  const up=await store(name,img).catch(e=>({ok:false,text:async()=>String(e.cause?.message||e.message)}));
  if(!up.ok){console.error('Supabase photo upload failed (check SUPABASE_URL, SUPABASE_KEY and the photos bucket):',up.status||'',await up.text?.());return send(res,502,{error:'Photo upload failed. Check the Supabase settings.'})}
  card.photos.push(name);
 }
 let r;try{r=await api('/transaction/initialize',{email:EMAIL,amount:PRICE[type],currency:'KES',callback_url:'https://'+req.headers.host+'/',metadata:JSON.stringify({card})})}catch(e){console.error('Could not reach Paystack (check PAYSTACK_SECRET_KEY):',e.cause?.message||e.name);return send(res,502,{error:'Could not reach Paystack. Check the Paystack key.'})}
 if(!r.status||!r.data?.reference)console.error('Paystack refused:',r.message);
 if(!r.status||!r.data?.reference)return send(res,502,{error:r.message||'Payment could not start.'});
 return send(res,200,{ref:r.data.reference,code:r.data.access_code,url:r.data.authorization_url});
}
if(u.pathname==='/api/status'){
 const ref=u.searchParams.get('ref')||'';
 if(!/^[\w.=-]{5,100}$/.test(ref))return send(res,400,{error:'Bad reference'});
 const d=(await api('/transaction/verify/'+encodeURIComponent(ref))).data||{};
 if(d.status==='failed')return send(res,200,{state:'failed'});
 const meta=typeof d.metadata==='string'?JSON.parse(d.metadata):d.metadata,card=meta?.card;
 if(d.status!=='success'||!card||d.currency!=='KES'||d.amount<PRICE[card.type])return send(res,200,{state:'pending'});
 return send(res,200,{state:'paid',token:seal(card)});
}
if(u.pathname==='/api/card'||u.pathname==='/api/photo'){
 const t=u.searchParams.get('t')||'',c=open(t);
 if(!c)return send(res,403,{error:'Invalid link'});
 if(c.answer){
  const guess=u.searchParams.get('a')||'';
  if(hash(guess)!==c.answer){
   if(guess){const k='g'+sign(t),now=Date.now(),g=(hits.get(k)||[]).filter(x=>now-x<600000);
    if(g.length>=10)return send(res,429,{error:'Too many tries. Wait 10 minutes.'});hits.set(k,[...g,now]);}
   return send(res,200,{locked:true,question:c.question,design:c.design,wrong:!!guess});
  }
  delete c.answer;
 }
 if(u.pathname==='/api/card')return send(res,200,c);
 const name=c.photos?.[Number(u.searchParams.get('i'))];
 const img=name&&await store(name);
 if(!img?.ok)return send(res,404,{error:'Photo not found'});
 return send(res,200,Buffer.from(await img.arrayBuffer()),'image/jpeg');
}
if(u.pathname==='/')return send(res,200,fs.readFileSync(__dirname+'/public/index.html'),'text/html; charset=utf-8');
send(res,404,{error:'Not found'});
}catch(e){console.error(e);send(res,500,{error:'Something went wrong. Try again.'})}}).listen(PORT);
