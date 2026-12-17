// Viewport lighting is independent of the WebGL scene.
(()=>{
 const motion=matchMedia('(prefers-reduced-motion: no-preference) and (any-pointer: fine)');
 const layer=document.createElement('div');
 layer.className='pointer-light';
 layer.setAttribute('aria-hidden','true');
 const trail=Array.from({length:10},(_,i)=>{
  const node=document.createElement('i');
  node.style.setProperty('--step',i);
  layer.append(node);
  return {node,x:0,y:0};
 });
 document.body.append(layer);
 let x=0,y=0,frame=0,last=0,shown=false;
 function draw(now){
  const dt=Math.min(60,now-last);
  last=now;
  let ax=x,ay=y;
  for(const [i,point] of trail.entries()){
   const blend=1-Math.exp(-dt/(i===0?38:14));
   point.x+=(ax-point.x)*blend;
   point.y+=(ay-point.y)*blend;
   const distance=Math.hypot(point.x-x,point.y-y);
   point.node.style.transform='translate3d('+point.x+'px,'+point.y+'px,0) translate(-50%,-50%)';
   if(i)point.node.style.opacity=Math.min(1,distance/24)*(1-i/11);
   ax=point.x;ay=point.y;
  }
  frame=Math.hypot(ax-x,ay-y)>.3?requestAnimationFrame(draw):0;
 }
 function hide(){
  shown=false;layer.classList.remove('visible');
  cancelAnimationFrame(frame);frame=0;
 }
 window.addEventListener('pointermove',event=>{
  if(!motion.matches||event.pointerType!=='mouse'){hide();return}
  x=event.clientX;y=event.clientY;
  if(!shown){
   for(const point of trail){point.x=x;point.y=y}
   shown=true;last=performance.now();layer.classList.add('visible');
  }
  if(!frame)frame=requestAnimationFrame(draw);
 },{passive:true,capture:true});
 window.addEventListener('pointerout',e=>{if(!e.relatedTarget)hide()});
 window.addEventListener('blur',hide);
 document.addEventListener('visibilitychange',hide);
 motion.addEventListener('change',hide);
})();
(()=>{
 const host=document.querySelector('.orbit');
 if(!host||!window.THREE||!window.orbitLand)return;
 const T=window.THREE,canvas=document.createElement('canvas');
 let renderer;
 try{renderer=new T.WebGLRenderer({canvas,alpha:true,antialias:true})}catch{return}
 const scene=new T.Scene(),camera=new T.PerspectiveCamera(38,1,.1,30);
 const earth=new T.Group();scene.add(earth);
 camera.position.z=3.85;
 const geo=new T.SphereGeometry(1,96,64);
 const vertexShader='varying vec3 v;void main(){v=normalMatrix*normal;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}';
 function layer(scale,fragmentShader,outer=false){
  const mesh=new T.Mesh(geo,new T.ShaderMaterial({vertexShader,fragmentShader,transparent:outer,depthWrite:!outer,side:outer?T.BackSide:T.FrontSide,blending:outer?T.AdditiveBlending:T.NormalBlending}));
  mesh.scale.setScalar(scale);scene.add(mesh);
 }
 layer(1,`varying vec3 v;void main(){vec3 n=normalize(v);float f=pow(1.-max(0.,n.z-.26),3.);
 gl_FragColor=vec4(vec3(.031,.012,.06)+vec3(.21,.08,.28)*max(0.,dot(n,normalize(vec3(-1.,1.,.35))))+f*vec3(1.,.44,.13),1.);}`);
 layer(1.23,`varying vec3 v;void main(){float a=pow(clamp((.32-normalize(v).z)*1.55,0.,1.),4.);gl_FragColor=vec4(1.,.26,.06,a*.67);}`,true);
 const mask=document.createElement('canvas');mask.width=1440;mask.height=720;
 const ctx=mask.getContext('2d');
 for(const polygon of window.orbitLand){
  ctx.beginPath();
  for(const ring of polygon)ring.forEach(([x,y],i)=>ctx[i?'lineTo':'moveTo']((x+180)*4,(90-y)*4));
  ctx.fill('evenodd');
 }
 const pixels=ctx.getImageData(0,0,1440,720).data;
 const rad=Math.PI/180;
 function point(lon,lat,r=1.003){
  return new T.Vector3(Math.sin(lon*rad)*Math.cos(lat*rad),Math.sin(lat*rad),Math.cos(lon*rad)*Math.cos(lat*rad)).multiplyScalar(r);
 }
 const dots=[],colors=[];
 for(let lat=-89;lat<90;lat+=1.06){
  const step=1.06/Math.cos(lat*rad);
  for(let lon=-180;lon<180;lon+=step){
   if(!pixels[4*(1440*Math.floor((90-lat)*4)+Math.floor((lon+180)*4))+3])continue;
   dots.push(point(lon,lat));
   colors.push(1,.18+.46*(lat+90)/180,.09+.32*Math.sin(lon*rad)**2);
  }
 }
 const cloud=new T.BufferGeometry().setFromPoints(dots);
 cloud.setAttribute('color',new T.Float32BufferAttribute(colors,3));
 const mat=new T.PointsMaterial({vertexColors:true,size:.019});
 earth.add(new T.Points(cloud,mat));
 const grid=new T.LineBasicMaterial({color:0xedb2ff,transparent:true,opacity:.17});
 function line(points,material){earth.add(new T.Line(new T.BufferGeometry().setFromPoints(points),material))}
 for(let i=-75;i<=75;i+=15)line(Array.from({length:181},(_,k)=>point(k*2,i)),grid);
 for(let i=0;i<360;i+=15)line(Array.from({length:91},(_,k)=>point(i,k*2-90)),grid);
 const paths=[],pin=new T.SphereGeometry(.014,12,10);
 const start=point(31,30,1.016);
 for(const [i,[x,y]] of [[-74,41],[-.1,51],[104,1],[77,28],[18,-34],[139,36],[-46,-23],[37,56],[116,40],[-17,15],[151,-34]].entries()){
  const end=point(x,y,1.016),mid=start.clone().add(end).normalize().multiplyScalar(1.18+start.distanceTo(end)*.48);
  const path=new T.QuadraticBezierCurve3(start,mid,end);
  const color=i%3?0xffcc95:0xe399ff;
  line(path.getPoints(96),new T.LineBasicMaterial({color,transparent:true,opacity:.74}));
  const marker=new T.Mesh(pin,new T.MeshBasicMaterial({color}));marker.position.copy(end);earth.add(marker);
  const pulse=marker.clone();pulse.scale.setScalar(.75);earth.add(pulse);paths.push({path,pulse});
 }
 const hub=new T.Mesh(pin,new T.MeshBasicMaterial({color:0xffffd5}));hub.scale.setScalar(2);hub.position.copy(start);earth.add(hub);
 // Fine dashed orbital scales and a tilted meridian above the surface.
 const instrument=new T.Group();scene.add(instrument);
 for(let i=0;i<3;i++){
  const pts=[],radius=1.13+i*.085;
  for(let j=0;j<240;j++){
   const angle=j*Math.PI/120;
   const length=j%10===0?.04:.011;
   for(const r of [radius,radius+length])pts.push(new T.Vector3(r*Math.cos(angle),r*Math.sin(angle),0));
  }
  const dial=new T.LineSegments(new T.BufferGeometry().setFromPoints(pts),
    new T.LineBasicMaterial({color:i===0?0xffbd76:0xdcb1ff,transparent:true,opacity:i===0?.72:.34}));
  dial.rotation.set(i===0?.12:1.22,i*.32,.3);instrument.add(dial);
 }
 const satellites=[];
 for(let i=0;i<3;i++){
  const bead=new T.Mesh(pin,new T.MeshBasicMaterial({color:0xffe5cd}));
  instrument.add(bead);satellites.push(bead);
 }
 host.append(canvas);
 canvas.tabIndex=0;
 let yaw=-.48,pitch=.37,zoom=1,drag=null,visible=false,dirty=true,last=0,time=0;
 const reduced=matchMedia('(prefers-reduced-motion: reduce)');
 let running=!reduced.matches;
 function scale(delta){zoom=T.MathUtils.clamp(zoom+delta,.78,1.48);dirty=true}
 function labels(){
  const en=document.documentElement.lang==='en';
  canvas.setAttribute('aria-label',en?'Interactive 3D model. Drag or use arrows.':'مجسم توضيحي، اسحب أو استخدم الأسهم');
 }
 labels();new MutationObserver(labels).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
 function rotate(x,y){yaw+=x;pitch=T.MathUtils.clamp(pitch+y,-1.4,1.4);dirty=true}
 canvas.onpointerdown=e=>{canvas.setPointerCapture(e.pointerId);drag=e};
 canvas.onlostpointercapture=()=>drag=null;
 canvas.onpointermove=e=>{if(drag&&drag.pointerId===e.pointerId){rotate((e.clientX-drag.clientX)*.009,(e.clientY-drag.clientY)*.009);drag=e}};
 canvas.onkeydown=e=>{
  const actions={ArrowRight:()=>rotate(.2,0),ArrowLeft:()=>rotate(-.2,0),ArrowUp:()=>rotate(0,-.2),ArrowDown:()=>rotate(0,.2),'+':()=>scale(.1),'-':()=>scale(-.1)};
  if(Object.hasOwn(actions,e.key)){e.preventDefault();actions[e.key]()}
 };
 const resize=new ResizeObserver(()=>{
  const w=host.clientWidth,h=host.clientHeight;if(!w||!h)return;
  renderer.setPixelRatio(Math.min(devicePixelRatio,1.75));renderer.setSize(w,h,false);
  camera.aspect=w/h;dirty=true;
 });
 resize.observe(host);
 const observer=new IntersectionObserver(([entry])=>{visible=entry.isIntersecting;dirty=true});
 observer.observe(host);
 const base=host.parentElement;
 const aim=new T.Vector2(),tilt=new T.Vector2();
 const surfaces='.hero-card,.orbit-cover,.view-head,.tool-card,.stat-card,.report-card,.scene-strip a,#stats>div';
 let active=null;
 function resetPointer(){
  active?.classList.remove('lit-surface');
  active=null;
  aim.set(0,0);
 }
 document.addEventListener('pointermove',event=>{
  if(event.pointerType!=='mouse'||reduced.matches||drag||event.buttons)return;
  const target=event.target.closest(surfaces);
  if(target!==active)resetPointer();
  if(!target)return;
  active=target;
  const rect=target.getBoundingClientRect();
  const x=T.MathUtils.clamp((event.clientX-rect.left)/rect.width,0,1);
  const y=T.MathUtils.clamp((event.clientY-rect.top)/rect.height,0,1);
  target.style.setProperty('--mouse-x',x*100+'%');
  target.style.setProperty('--mouse-y',y*100+'%');
  target.style.setProperty('--pitch',(0.5-y)*7+'deg');
  target.style.setProperty('--yaw',(x-0.5)*9+'deg');
  target.classList.add('lit-surface');
  if(target.contains(host))aim.set((x-.5)*.46,(y-.5)*.28);
 },{passive:true});
 document.addEventListener('pointerout',e=>{
  if(active&&!active.contains(e.relatedTarget))resetPointer();
 });
 window.addEventListener('blur',resetPointer);
 reduced.addEventListener('change',()=>{
  running=!reduced.matches;
  resetPointer();tilt.set(0,0);dirty=true;
 });
 const gallery=window.createGallery?.(T);
 let art=null,view='overview';
 const selector=document.getElementById('models');
 if(selector && gallery){
  const keys=['overview','nmap','wireshark','openvas','metasploit','reports'];
  const names=['Orbit','Network','Wave','Shield','Knot','Archive'];
  const arabic=['الكرة الأرضية','شبكة','موجة','درع','عقدة','أرشيف'];
  const translate=()=>[...selector.children].forEach((button,i)=>{
   button.title=document.documentElement.lang==='ar'?arabic[i]:names[i];
   button.setAttribute('aria-label',button.title);
  });
  keys.forEach((key,i)=>{
   const button=document.createElement('button'),img=new Image();
   img.alt='';img.src='orbit/'+key+'.jpg';button.append(img);
   button.setAttribute('aria-pressed',i===0);
   button.onclick=()=>{
    art=i?gallery.get(key):null;
    host.querySelector('.orbit-caption').textContent='0'+(i+1)+'    /    '+names[i].toUpperCase();
    for(const child of selector.children)child.setAttribute('aria-pressed',child===button);
    yaw=-.48;pitch=.37;zoom=1;dirty=true;
   };
   selector.append(button);
  });
  translate();
  new MutationObserver(translate).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
 }
 function updateView(){
  const active=document.querySelector('.view.active');
  if(!active||!gallery)return;
  const key=active.id.slice(5);
  if(view===key)return;
  resetPointer();tilt.set(0,0);
  view=key;
  const header=active.querySelector('.view-head');
  art=header?gallery.get(key):null;
  (header||base).append(host);
  host.querySelector('.orbit-caption').textContent=art?'CYBERLAB   /   '+key.toUpperCase():'CYBERLAB   /   3D ART';
  host.classList.toggle('sculpture',!!art);
  yaw=-.48;pitch=.37;zoom=1;dirty=true;drag=null;
  labels();
 }
 const tabs=new MutationObserver(updateView);
 document.querySelectorAll('.view').forEach(el=>tabs.observe(el,{attributes:true,attributeFilter:['class']}));
 updateView();
 function frame(now){
  if(!visible||document.hidden||(!running&&!dirty)||now-last<32)return;
  const dt=Math.min(.06,(now-last)/1000);last=now;
  if(running&&!drag){if(!art)yaw+=dt*.045;time+=dt}
  if(!drag)tilt.lerp(aim,1-Math.exp(-dt*8));
  const viewPitch=pitch+tilt.y,viewYaw=yaw+tilt.x;
  instrument.rotation.x=-tilt.y*.8;
  instrument.rotation.y=-tilt.x*.8;
  instrument.visible=!art;
  instrument.rotation.z=time*.035;
  satellites.forEach((bead,i)=>{
   const a=i*2.094+time*.16;
   bead.position.set(1.13*Math.cos(a),1.13*Math.sin(a)*.993,.135*Math.sin(a));
  });
  earth.rotation.set(viewPitch,viewYaw,0,'XYZ');
  camera.zoom=zoom*Math.min(1,camera.aspect);camera.updateProjectionMatrix();
  paths.forEach(({path,pulse},i)=>path.getPoint((time*.27+i*.31)%1,pulse.position));
  if(art){
   camera.zoom*=.82;camera.updateProjectionMatrix();
   art.update(time,viewPitch,viewYaw+.4*Math.sin(time*.48));renderer.render(art.scene,camera);
  }else renderer.render(scene,camera);
  dirty=false;
 }
 canvas.addEventListener('webglcontextlost',()=>host.classList.remove('ready'));
 canvas.addEventListener('webglcontextrestored',()=>{dirty=true;host.classList.add('ready')});
 host.classList.add('ready');renderer.setAnimationLoop(frame);
 window.addEventListener('pagehide',e=>{
  if(e.persisted)return;
  tabs.disconnect();gallery?.dispose();resize.disconnect();observer.disconnect();renderer.setAnimationLoop(null);
  scene.traverse(o=>{o.geometry?.dispose();o.material?.dispose()});renderer.dispose();
 });
})();
