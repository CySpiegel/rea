import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { sha256Hex } from "../../src/kernel/sha256Hex.js";

export const writeZwordCommand = async (root: string, bytes: Uint8Array) => {
  const command = join(root, "fake engine");
  const id = sha256Hex(bytes);
  const control = join(root, "control");
  await writeFile(control, "normal");
  await writeFile(
    command,
    `#!${process.execPath}
const fs=require("node:fs");
const [verb,...args]=process.argv.slice(2);
const mode=fs.readFileSync(__dirname+"/control","utf8");
const offset=Number(args[args.indexOf("--offset")+1]);
const binary_id="${id}";
const address="0x4010";
const index={status:"partial",index_id:"a".repeat(64)};
const target={address,name:"scale_value"};
const send=data=>console.log(JSON.stringify({binary_id,...data}));
switch(verb){
case "--version":
  fs.writeFileSync(__dirname+"/probed","version");
  console.log(mode==="old"?"zword 0.1.0":"zword 0.2.4 (fixture)");
  break;
case "import":
  fs.writeFileSync(__dirname+"/workspace",process.cwd());
  fs.mkdirSync(".zword",{recursive:true});
  send({binary_id:mode==="wrong"?"d".repeat(64):binary_id,source:args.at(-1),size:${bytes.length},path:".zword/objects/"+binary_id.slice(0,2)+"/"+binary_id+"/input.bin"});
  break;
case "sweep-prepare":
  send({candidate_count:2,sweep_id:index.index_id,discovery_status:"partial",discovery_warnings:["fixture"]});
  break;
case "sweep-page":
  send({offset,next_offset:mode==="loop"?0:offset?null:1,sweep_id:index.index_id,entries:[{candidate:{address:offset?16400:16384,name:offset?"scale_value":"main",confidence:"symbol_table",evidence:[]}}]});
  break;
case "find-function":{
  const query=args.at(-1);
  const matches=query==="missing"?[]:[{...target,kind:"function",decompilable:true}];
  if(query==="external")matches.splice(0,1,{address:"0x6000",name:query,kind:"import",decompilable:false});
  if(query==="duplicate")matches.push({...matches[0],address:"0x4020"});
  send({offset,next_offset:null,query,index,match:"exact",matches,total:matches.length,status:"partial"});
  break;
}
case "symbols":
  send({offset,next_offset:null,symbols:[],total:0,status:"complete",not_read:[],warnings:[]});
  break;
case "inspect":
  send({path:args[0],segments_page:{offset,next_offset:null,total:1},image:{format:"elf",architecture:"x86_64",segments:[{address:"0x4000",name:"code",memory_size:256,file_offset:0,file_size:256,readable:true,writable:false,executable:true}]}});
  break;
case "xrefs":
  send({offset,next_offset:null,total:1,status:"partial",subject:{targets:[{address:"0x6000"}]},reference_index:index,references:[{source:"0x4015",target:"0x6000",kind:"indirect_call_slot",function:target}]});
  break;
case "function-at":
  if(args[1]==="0x6000"){send({address:args[1],status:"partial",index,match:"gap",function:null});break;}
  send({address:args[1],status:"partial",index,match:args[1]===address?"entry":"body",function:target});
  break;
case "decompile":
  if(mode==="hang"){
    fs.writeFileSync(__dirname+"/busy",String(process.pid));
    setInterval(()=>{},1000);
    break;
  }
  if(!["--no-debug-info","--no-annotations","--no-types","--no-classes"].every(flag=>args.includes(flag)))process.exit(1);
  if(mode==="invalid"){console.log("{");break;}
  if(mode==="error"){send({status:"error",message:"decoding refused"});process.exitCode=1;break;}
  send({address,address_match:"entry",offset,next_offset:offset?null:1,status:"complete",analysis_status:"partial",complete_text:false,lines_returned:1,pseudocode:offset?"  return 17; }\\n":"int scale_value() {\\n",graph:{artifact_id:"b".repeat(64),status:"partial"},decompilation:{artifact_id:(mode==="replace"&&offset?"e":"c").repeat(64),graph_artifact_id:"b".repeat(64),line_count:2,status:"partial",ir_status:"partial",ssa_status:"partial"}});
  break;
case "analyze-id":
  send({address,artifact_id:index.index_id,status:"complete"});
  break;
case "read":
  send({address,artifact_id:index.index_id,status:"complete",offset,next_offset:null,instruction_count:2,block_count:1,warnings:[],warnings_truncated:false,blocks:[{start:address,successors:[],instructions:[
    {address,text:"call 0000000000005000h",size:5,bytes:"e8eb0f0000",flow:"call"},
    {address:"0x4015",size:2,text:"call rax",bytes:"ffd0",flow:"indirect_call"}
  ]}]});
  break;
case "instructions-at":
  if(args[1]!==address)process.exit(2);
  send({address,status:"complete",instructions:[{address,size:5,bytes:mode==="mismatch"?"e800000000":"e8eb0f0000",target:"0x5000",target_kind:"call"}]});
  break;
case "search-insns":{
  if(args[1]!=="*"||!args.includes("linear")||!args.includes("off"))process.exit(1);
  const continued=args.includes("--cursor=c1.1");
  const hit=continued?
    {address:"0x4014",bytes:"00 00 00 00",text:"ret"}:
    {address,bytes:"20 04 40 f9",text:"ldr x0, [x1, #8]"};
  send({tool:"search_instructions",query:{pattern:"*",instructions:1},status:"complete",functions:index,
    work:{stopped:null,instructions_decoded:2},source:{kind:"linear_scan",ranges:{count:1,listed:[{address,size:8}]}},
    total:2,returned:mode==="mismatch"?2:1,skipped:continued?1:0,next_cursor:continued?null:"c1.1",
    hits:[{...hit,function:target,reached:"linear_scan"}]});
  break;
}
case "search-bytes":
  if(args[1]!=="e? ??" || !args.includes("0x4010..0x4015")) process.exit(1);
  send({tool:"search_bytes",query:{pattern:args[1]},status:"complete",work:{stopped:null,bytes_scanned:5},scope:{bytes:5,scope:{kind:"range",start:address,end:"0x4015"},ranges:{count:1,listed:[{address,file_offset:16,name:"code",size:5}]}},total:1,returned:1,next_cursor:null,functions:{state:"stored"},hits:[{address,function:target,file_offset:mode==="mismatch"?17:16,bytes:"e8 eb"}]});
  break;
case "callees":
  send({offset,next_offset:null,direction:"callees",total:3,subject:{function:target},reference_index:index,status:"partial",callees:[
    {via:"call",address:"0x5000",call_site_count:1,call_sites:[address]},
    {via:"tail_jump",address:"0x5010",call_site_count:1,call_sites:["0x4016"]},
    {via:"call_through_slot",slot_address:"0x6010",call_site_count:1,call_sites:["0x4015"]}
  ]});
  break;
default: process.exit(2);
}
`,
    { mode: 0o700 },
  );
  return { id, command, control };
};
