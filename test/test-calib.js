const fs=require('fs'),path=require('path');
const C=require('../precheck-core.js');
const stock=JSON.parse(fs.readFileSync(__dirname+"/../data/stock-4.14.7.json",'utf8'));
// expected = what wazuh-analysisd -t 4.14.7 printed (calibration runs 02/10)
const cases={
 T1:{dir:'cal/T1',ren:{'r.xml':'local_rules.xml'},exp:['STATIC_FIELD']},
 T2:{dir:'cal/T2',ren:{'r.xml':'local_rules.xml'},exp:['DUPLICATE']},
 T3:{dir:'cal/T3',ren:{'r.xml':'local_rules.xml'},exp:['DUPLICATE']},
 T4:{dir:'cal/T4',ren:{'r.xml':'local_rules.xml'},exp:['IF_SID_MISSING','RULE_IGNORED']},
 T5:{dir:'cal/T5',ren:{'r.xml':'local_rules.xml'},exp:['IF_MATCHED_SID_MISSING']},
 T6:{dir:'cal/T6',ren:{'r.xml':'local_rules.xml'},exp:['OVERWRITE_NOTHING']},
 T7:{dir:'cal/T7',ren:{'d.xml':'local_decoder.xml'},exp:['DECODER_PARENT']},
 T8:{dir:'cal/T8',ren:{'r.xml':'local_rules.xml'},exp:['XML']},
 T9:{dir:'cal/T9',ren:{'r.xml':'local_rules.xml'},exp:['IF_GROUP_MISSING']},
 T10:{dir:'cal/T10',ren:{'r.xml':'local_rules.xml'},exp:['STATIC_FIELD']},
 T11:{dir:'cal2/T11',ren:{},exp:['IF_SID_MISSING','RULE_IGNORED']},
 T12:{dir:'cal2/T12',ren:{},exp:['IF_SID_MISSING','RULE_IGNORED']},
 T13:{dir:'cal2/T13',ren:{},exp:[]},
 T14:{dir:'cal3/T14',ren:{},exp:['IF_SID_MISSING','RULE_IGNORED']},
 T15:{dir:'cal3/T15',ren:{},exp:['IF_GROUP_MISSING']},
};
let ok=0,bad=0;
for(const [k,c] of Object.entries(cases)){
  const d=path.join(__dirname,'cases',c.dir);
  const files=fs.readdirSync(d).filter(f=>f.endsWith('.xml')).map(f=>({name:c.ren[f]||f,text:fs.readFileSync(path.join(d,f),'utf8')}));
  const got=[...new Set(C.analyze(files,stock).filter(x=>x.code!=='ID_RANGE').map(x=>x.code))].sort();
  const exp=[...c.exp].sort();
  const pass=JSON.stringify(got)===JSON.stringify(exp);
  pass?ok++:bad++;
  console.log((pass?'PASS':'FAIL'),k,'got',got.join(',')||'-','exp',exp.join(',')||'-');
}
console.log(`\n${ok}/${ok+bad} match wazuh-analysisd -t 4.14.7`);
