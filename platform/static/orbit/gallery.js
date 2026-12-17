// Decorative geometry only. No API, host or session data is used.
window.createGallery = T => {
 const cache=new Map();
 const palette={nmap:0xffad66,wireshark:0xd094ff,openvas:0x74f6d9,metasploit:0xff739c,reports:0xffba66};
 function build(key){
  const scene=new T.Scene(),model=new T.Group(),moving=[];
  scene.add(model);
  const tint=palette[key];
  const metal=new T.MeshStandardMaterial({color:0x413250,metalness:.68,roughness:.26,flatShading:true});
  const light=new T.MeshStandardMaterial({color:tint,emissive:tint,emissiveIntensity:.32,roughness:.24,metalness:.3});
  const outline=new T.LineBasicMaterial({color:tint,transparent:true,opacity:.85});
  const white=new T.MeshBasicMaterial({color:0xe0ffff});
  function mesh(geo,material,parent=model){
   const m=new T.Mesh(geo,material);parent.add(m);return m;
  }
  function edged(geo,parent=model){
   const m=mesh(geo,metal,parent);
   m.add(new T.LineSegments(new T.EdgesGeometry(geo,22),outline));return m;
  }
  for(const [color,x,y,z] of [[0xffffff,2,4,3],[tint,-2,1,-1],[0xb457ff,0,-3,1]]){
   const l=new T.DirectionalLight(color,3);l.position.set(x,y,z);scene.add(l);
  }
  scene.add(new T.AmbientLight(0x88bbee,1.1));
  const ring=(r,w=.006,mat=light)=>mesh(new T.TorusGeometry(r,w,8,120),mat);
  const bead=new T.SphereGeometry(.035,12,8);
  if(key==='nmap'){
   const shell=new T.IcosahedronGeometry(.85,1);
   model.add(new T.LineSegments(new T.WireframeGeometry(shell),outline));
   const nodes=new Set(),p=shell.attributes.position;
   for(let i=0;i<p.count;i++){
    const v=new T.Vector3().fromBufferAttribute(p,i);
    if(nodes.has(v.toArray().join()))continue;
    nodes.add(v.toArray().join());mesh(bead,white).position.copy(v);
   }
   edged(new T.IcosahedronGeometry(.39,0));
   for(const a of [-.5,.5])ring(1.07).rotation.set(1.25,a,a);
  }else if(key==='wireshark'){
   // A travelling wave through a point field.
   const g=new T.BufferGeometry(),xyz=[],rgb=[];
   for(let i=0;i<122;i++)for(let j=0;j<56;j++){
    xyz.push(i/46-1.32,0,j/45-.61);rgb.push(.34+j/91,.09+j/125,1);
   }
   const pos=new T.Float32BufferAttribute(xyz,3);
   g.setAttribute('position',pos);g.setAttribute('color',new T.Float32BufferAttribute(rgb,3));
   model.add(new T.Points(g,new T.PointsMaterial({size:.023,vertexColors:true})));
   moving.push(t=>{
    for(let i=0;i<pos.count;i++){
     const x=pos.getX(i),z=pos.getZ(i);
     pos.setY(i,.35*Math.sin(4*x+3*z+t)*Math.cos(2*z)+.18*Math.cos(7*z-2*x-t));
    }
    pos.needsUpdate=true;
   });
  }else if(key==='openvas'){
   const shape=new T.Shape();
   shape.moveTo(0,.9);shape.lineTo(.72,.62);shape.bezierCurveTo(.72,-.25,.65,-.52,0,-.96);
   shape.bezierCurveTo(-.65,-.52,-.72,-.25,-.72,.62);shape.closePath();
   const shield=new T.ExtrudeGeometry(shape,{depth:.12,bevelSegments:3,bevelThickness:.04,bevelSize:.04});
   edged(shield);
   const inner=edged(shield);inner.scale.setScalar(.84);inner.position.z=.1;
   for(const [x,y,a,w] of [[-.16,-.07,-.74,.39],[.12,.02,.85,.66]]){
    const bar=mesh(new T.BoxGeometry(w,.105,.06),light);bar.position.set(x,y,.31);bar.rotation.z=a;
   }
   ring(1.08,.005).rotation.y=.4;
  }else if(key==='metasploit'){
   const knot=new T.TorusKnotGeometry(.58,.175,180,12,2,3);
   mesh(knot,metal);
   model.add(new T.LineSegments(new T.WireframeGeometry(knot),new T.LineBasicMaterial({color:tint,transparent:true,opacity:.42})));
   ring(1.07,.008).rotation.x=.6;
  }else{
   for(let i=-2;i<=2;i++){
    const sheet=edged(new T.BoxGeometry(1.32,.08,1.02));
    sheet.rotation.y=.12*i;
    for(let n=0;n<4;n++){
     const stripe=mesh(new T.BoxGeometry(.88-n*.09,.012,.03),light,sheet);
     stripe.position.set(-n*.045,.046,n*.15-.26);
    }
    moving.push(t=>sheet.position.y=i*(.265+.035*Math.sin(t)));
   }
  }
  const satellites=new T.Group();model.add(satellites);
  for(let i=0;i<8;i++){
   const dot=mesh(bead,i%2?light:white,satellites);
   dot.scale.setScalar(i%2?.36:.55);
   dot.position.set(Math.cos(i*.7854)*1.09,Math.sin(i*.7854)*1.09,0);
  }
  moving.push(t=>satellites.rotation.z=t*.25);
  const halo=new T.RingGeometry(1.16,1.164,160);
  scene.add(new T.Mesh(halo,new T.MeshBasicMaterial({color:tint,transparent:true,opacity:.24})));
  const ticks=[];
  for(let i=0;i<120;i++){
   const a=i*Math.PI/60;
   for(const r of [1.18,i%5?1.19:1.23])ticks.push(new T.Vector3(Math.cos(a)*r,Math.sin(a)*r,0));
  }
  scene.add(new T.LineSegments(new T.BufferGeometry().setFromPoints(ticks),outline));
  return {scene,update(t,x,y){
   model.rotation.set(x+(key==='reports' ? .19 : 0),y,0);
   moving.forEach(fn=>fn(t));
  }};
 }
 return {get(key){if(!cache.has(key))cache.set(key,build(key));return cache.get(key)},
 dispose(){cache.forEach(({scene})=>scene.traverse(o=>{o.geometry?.dispose();o.material?.dispose()}));cache.clear()}};
};
