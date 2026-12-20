import { useLayoutEffect, useMemo, useRef, useState } from "react";
import * as T from "three";
import { SVGRenderer } from "three/addons/renderers/SVGRenderer.js";
import { frameScene, indexScene } from "../../packet/scene";
import type { Scenario } from "../../packet/types";

const position = (x: number, y: number, h = 0) => new T.Vector3((x-50)*.17, h, (y-50)*.14);
const initial = {angle: .32, tilt: .60, zoom: 1};
const clamp = (v:number, min:number, max:number) => Math.max(min, Math.min(max, v));

function createScene(scenario: Scenario) {
  const scene = new T.Scene();
  const camera = new T.OrthographicCamera(-9,9,5,-5,.1,100);
  const renderer = new SVGRenderer();
  renderer.setPrecision(2);
  renderer.setClearColor(new T.Color("#091526"), 1);
  const lamp = new T.DirectionalLight(0xe0faff, 2.1);
  lamp.position.set(-3,8,5);
  scene.add(lamp, new T.AmbientLight(0xb9d7ff,1.35));
  const grid = new T.GridHelper(28,28,0x243c54,0x172e44);
  grid.material.color.setHex(0x21374f);
  grid.material.vertexColors = false;
  grid.position.y = -.23;
  scene.add(grid);
  const geo = new T.BoxGeometry();
  const mats = new Map<number,T.MeshLambertMaterial>();
  const cyan = 0x50eed0;
  for (const d of scenario.devices) {
    const g = new T.Group();
    g.position.copy(position(d.x,d.y));
    scene.add(g);
    function box(w:number,h:number,z:number,y:number,color:number,front=0,x=0) {
      let mat = mats.get(color);
      if (!mat) { mat = new T.MeshLambertMaterial({color}); mats.set(color,mat); }
      const part = new T.Mesh(geo,mat);
      part.scale.set(w,h,z);
      part.position.set(x,y,front);
      g.add(part);
      return part;
    }
    box(1.82,.16,1.46,-.08,0x254464);
    box(1.64,.04,1.29,.025,0x497896);
    if (d.kind === "client" || d.kind === "browser") {
      box(1.32,.84,.12,.52,0x6389af,-.26);
      box(1.16,.7,.04,.52,0x102e44,-.18);
      box(.47,.055,.06,.64,cyan,-.14,-.22);
      box(.68,.04,.06,.49,0x74bfee,-.14,-.12);
      box(1.35,.08,.78,.11,0x9bb7d1,.13);
      box(1,.02,.29,.16,0x274264,.09);
    } else if (d.kind==="firewall") {
      for(let row=0;row<3;row++) for(let i=0;i<3;i++)
        box(.41,.27,.5,.21+row*.3,0xd4875d,0,(i-1)*.45+(row%2)*.12);
    } else {
      const layers = d.kind==="router" || d.kind==="api" ? 1 : 3;
      for(let i=0;i<layers;i++){
        const height=.22+i*.32;
        box(1.22,.28,.86,height,0x4978a6);
        box(1.1,.18,.04,height,0x122f49,.438);
        box(.36,.04,.03,height,0x8baece,.47,-.26);
        box(.09,.07,.03,height,cyan,.47,.4);
      }
    }
  }
  const linkMat = new T.LineBasicMaterial({color:0x64c8cd, linewidth:2});
  const edges = indexScene(scenario).links.map(l => {
    const line = new T.Line(new T.BufferGeometry().setFromPoints(l.curve.points.map(p=>position(p.x,p.y,.26))), linkMat);
    scene.add(line);
    return line;
  });
  function draw(width:number,height:number,view:typeof initial) {
    const c=Math.cos(view.angle), s=Math.sin(view.angle);
    const points=scenario.devices.map(d=>position(d.x,d.y));
    const spanX=Math.max(0,...points.map(p=>Math.abs(c*p.x-s*p.z)));
    const spanY=Math.max(0,...points.map(p=>Math.abs(s*p.x+c*p.z)*Math.sin(view.tilt)));
    const halfWidth = Math.max(8.7, spanX+1.4, width / height * Math.max(3.4,spanY+1.65))/view.zoom;
    const halfHeight = halfWidth*height/width;
    Object.assign(camera,{left:-halfWidth,right:halfWidth,top:halfHeight,bottom:-halfHeight});
    camera.position.set(25*Math.sin(view.angle)*Math.cos(view.tilt),25*Math.sin(view.tilt),25*Math.cos(view.angle)*Math.cos(view.tilt));
    camera.lookAt(0,0,0);
    camera.updateProjectionMatrix();
    camera.updateMatrixWorld();
    renderer.setSize(width,height);
    renderer.render(scene,camera);
  }
  return {camera,renderer,draw,dispose(){
    geo.dispose(); grid.dispose(); linkMat.dispose(); mats.forEach(m=>m.dispose());
    edges.forEach(l=>l.geometry.dispose());
  }};
}

export default function Network3D({scenario,time,es,onExit,onSelect,onSeek}:{
  scenario:Scenario; time:number; es:boolean; onExit:()=>void; onSelect:(id:string)=>void; onSeek:(t:number)=>void
}) {
  const mount = useRef<HTMLDivElement>(null);
  const [view,setView] = useState(initial);
  const [size,setSize] = useState({width:0,height:0});
  const scene = useMemo(()=>createScene(scenario),[scenario]);
  const drag = useRef<{x:number;y:number;view:typeof initial}|null>(null);
  const [reduced] = useState(()=>matchMedia("(prefers-reduced-motion: reduce)").matches);
  useLayoutEffect(()=>{
    const node = mount.current!;
    node.replaceChildren(scene.renderer.domElement);
    const observer = new ResizeObserver(()=>setSize({width:node.clientWidth,height:node.clientHeight}));
    observer.observe(node);
    return ()=>{ observer.disconnect(); node.replaceChildren(); scene.dispose(); };
  },[scene]);
  const compact = scenario.devices.length > 5 && size.width < 720;
  const [revision,refresh] = useState(0);
  useLayoutEffect(()=>{
    if(size.width && size.height) { scene.draw(size.width,size.height,view); refresh(r=>r+1); }
  },[scene,size,view]);
  const project = (x:number,y:number,h:number) => {
    const p = position(x,y,h).project(scene.camera);
    return {left: (1+p.x)*50+"%", top: (1-p.y)*50+"%"};
  };
  const frame = frameScene(scenario,time,reduced);
  const zoom = (factor:number) => setView(v=>({...v,zoom:clamp(v.zoom*factor,.65,2.3)}));
  const turn = (n:number) => setView(v=>({...v,angle:v.angle+n}));
  return <div className="ps-depth-wrap">
    <div className="ps-orbit">
      <button type="button" onClick={onExit}>2D</button>
      <button type="button" aria-label={es?"Girar a la izquierda":"Rotate left"} onClick={()=>turn(-.26)}>↶</button>
      <button type="button" aria-label={es?"Girar a la derecha":"Rotate right"} onClick={()=>turn(.26)}>↷</button>
      <button type="button" aria-label={es?"Alejar":"Zoom out"} onClick={()=>zoom(.84)}>−</button>
      <button type="button" onClick={()=>setView(initial)}>{es?"Centrar":"Reset"}</button>
      <button type="button" aria-label={es?"Acercar":"Zoom in"} onClick={()=>zoom(1.19)}>+</button>
    </div>
    <div className="ps-world" onPointerDown={e=>{
      if((e.target as Element).closest("button")) return;
      drag.current={x:e.clientX,y:e.clientY,view}; e.currentTarget.setPointerCapture(e.pointerId);
    }} onLostPointerCapture={()=>drag.current=null} onPointerMove={e=>{
      const d=drag.current;
      if(!d || !e.currentTarget.hasPointerCapture(e.pointerId)) return;
      setView({...d.view,angle:d.view.angle-(e.clientX-d.x)*.009,tilt:clamp(d.view.tilt+(e.clientY-d.y)*.008,.21,1.39)});
    }}>
      <div className="ps-space" ref={mount} aria-hidden="true" />
      {revision>0 && scenario.devices.map((d,i)=><span key={d.id} title={d.label} className={"ps-tag"+(frame.hot.has(d.id)?" lit":"")} style={project(d.x,d.y,-.55)}>{compact?i+1:d.label}</span>)}
      {frame.flights.map(f=>{
        const a=position(f.x,f.y,.26).project(scene.camera);
        const r=f.angle*Math.PI/180;
        const b=position(f.x+Math.cos(r),f.y+Math.sin(r),.26).project(scene.camera);
        return <button type="button" key={f.id} className="ps-dot3" aria-label={f.label} onClick={()=>onSelect(f.id)}
          style={{...project(f.x,f.y,.26),color:f.color,transform:"translate(-50%,-50%) rotate("+Math.atan2((a.y-b.y)*size.height,(b.x-a.x)*size.width)+"rad)"}}>➤</button>;
      })}
    </div>
    {compact && <div className="ps-key3">{scenario.devices.map((d,i)=><span key={d.id}>{i+1} · {d.label}</span>)}</div>}
    <div className="ps-flight-list">{frame.flights.map(f=><button key={f.id} type="button" style={{color:f.color}} onClick={()=>onSelect(f.id)}>{f.label}</button>)}
      {!frame.flights.length && (scenario.packets[0] && time < scenario.packets[0].start ?
        <button type="button" onClick={()=>onSeek(scenario.packets[0]!.start+.1)}>{es?"Ir al primer evento":"Skip to first event"}</button> :
        <span>{es?"Arrastra para girar":"Drag to rotate"}</span>)}
    </div>
  </div>;
}
