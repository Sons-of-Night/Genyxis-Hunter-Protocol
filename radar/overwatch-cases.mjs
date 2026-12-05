/** Persistent investigation evidence and operator dispositions; no automatic closure. */
import {DatabaseSync} from 'node:sqlite';
import {lstatSync,realpathSync,openSync,closeSync,constants} from 'node:fs';
import {join} from 'node:path';
const ID=/^[0-9a-f]{24}$/;
const states={start_review:'reviewing',report_remediation:'remediation_reported',reopen:'unreviewed'};
export function openCases(dir){
 const ds=lstatSync(dir);
 if(!ds.isDirectory()||ds.isSymbolicLink()||realpathSync(dir)!==dir||ds.uid!==process.getuid()||ds.mode&0o077)throw Error('Unsafe case directory');
 const path=join(dir,'cases.sqlite');
 try{closeSync(openSync(path,constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW|constants.O_WRONLY,0o600));}
 catch(e){if(e.code!=='EEXIST')throw e;}
 const st=lstatSync(path);
 if(!st.isFile()||st.isSymbolicLink()||st.uid!==process.getuid()||st.nlink!==1||st.mode&0o077)throw Error('Unsafe case database');
 const db=new DatabaseSync(path);
 db.exec("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA busy_timeout=2000; PRAGMA foreign_keys=ON");
 db.exec("CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, finding TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, sightings INTEGER NOT NULL, status TEXT NOT NULL CHECK(status IN ('unreviewed','reviewing','remediation_reported')), revision INTEGER NOT NULL, in_latest_sample INTEGER NOT NULL CHECK(in_latest_sample IN (0,1))); CREATE TABLE IF NOT EXISTS reviews(seq INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), old_status TEXT NOT NULL, new_status TEXT NOT NULL, revision INTEGER NOT NULL, at INTEGER NOT NULL, UNIQUE(case_id,revision));");
 const transaction=fn=>{db.exec('BEGIN IMMEDIATE');try{const x=fn();db.exec('COMMIT');return x;}catch(e){db.exec('ROLLBACK');throw e;}};
 function observe(findings,at,complete){
  if(!Array.isArray(findings)||findings.length>256||!Number.isSafeInteger(at)||at<=0||typeof complete!=='boolean')throw Error('Invalid observation');
  return transaction(()=>{
   // Absence from any bounded sample is never a remediation verdict.
   db.exec('UPDATE cases SET in_latest_sample=0');
   const put=db.prepare("INSERT INTO cases VALUES(?,?,?,?,1,'unreviewed',0,1) ON CONFLICT(id) DO UPDATE SET finding=excluded.finding,last_seen=excluded.last_seen,sightings=cases.sightings+1,in_latest_sample=1");
   for(const f of findings){if(!ID.test(f.id??''))throw Error('Invalid case id');const raw=JSON.stringify(f);if(Buffer.byteLength(raw)>32768)throw Error('Case bounds');put.run(f.id,raw,at,at);}
   if(db.prepare('SELECT count(*) AS n FROM cases').get().n>5000)throw Error('Case capacity reached; preserve evidence');
  });
 }
 function rows(){
  const list=db.prepare("SELECT * FROM cases ORDER BY in_latest_sample DESC, CASE status WHEN 'unreviewed' THEN 0 WHEN 'reviewing' THEN 1 ELSE 2 END, last_seen DESC,id LIMIT 256").all();
  return list.map(r=>({...JSON.parse(r.finding),firstSeen:r.first_seen,lastSeen:r.last_seen,sightings:r.sightings,reviewStatus:r.status,revision:r.revision,inLatestSample:!!r.in_latest_sample}));
 }
 function review(p,at){
  if(!p||Object.keys(p).sort().join(',')!=='action,id,revision'||!ID.test(p.id??'')||!Object.hasOwn(states,p.action)||!Number.isSafeInteger(p.revision)||p.revision<0)throw Error('Invalid review request');
  return transaction(()=>{
   const r=db.prepare('SELECT status,revision FROM cases WHERE id=?').get(p.id);
   if(!r||r.revision!==p.revision)throw Error('Unknown case or stale revision');
   const status=states[p.action];if(status===r.status)throw Error('No status change');
   if(p.action==='report_remediation'&&r.status!=='reviewing')throw Error('Begin review first');
   if(db.prepare('SELECT count(*) AS n FROM reviews').get().n>=50000)throw Error('Audit capacity reached');
   db.prepare('UPDATE cases SET status=?,revision=revision+1 WHERE id=? AND revision=?').run(status,p.id,p.revision);
   db.prepare('INSERT INTO reviews(case_id,old_status,new_status,revision,at) VALUES(?,?,?,?,?)').run(p.id,r.status,status,p.revision+1,at);
   return {id:p.id,reviewStatus:status,revision:p.revision+1};
  });
 }
 return {observe,rows,review,close:()=>db.close()};
}
