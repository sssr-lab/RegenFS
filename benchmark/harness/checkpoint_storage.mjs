/** Original ContextFS extension PATH observer; no payload reads or new saves. */
import fs from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { setImmediate as yieldTurn } from 'node:timers/promises';

export async function collectDirectory(root, cancelled) {
  const begin = process.hrtime.bigint();
  const seen = new Set(); const errors = new Set();
  let logical=0n, allocated=0n, files=0, directories=0, device;
  async function visit(name, top=false) {
    if (cancelled()) throw new Error('observer cancelled');
    try {
      const info = await fs.lstat(name, {bigint:true});
      if (top) {
        if (!info.isDirectory()) throw new Error('task root is not a real directory');
        device=info.dev;
      }
      if (info.dev!==device || info.blocks===undefined) throw new Error('unsupported filesystem');
      const key=`${info.dev}:${info.ino}`;
      if (!seen.has(key)) {allocated+=info.blocks*512n;seen.add(key);}
      if (info.isFile()) {logical+=info.size;files++;}
      else if (info.isDirectory()) {
        directories++;
        const entries=await fs.readdir(name);
        for (const entry of entries) {await visit(path.join(name,entry));await yieldTurn();}
      }
    } catch(error) {
      if (cancelled()) throw error;
      errors.add(error.code ?? error.name);
    }
  }
  await visit(root,true);
  const end=process.hrtime.bigint();
  if (logical>BigInt(Number.MAX_SAFE_INTEGER) || allocated>BigInt(Number.MAX_SAFE_INTEGER)) errors.add('UnsafeInteger');
  return {status:errors.size?'unavailable':'ok',logical_bytes:errors.size?null:Number(logical),
    allocated_bytes:errors.size?null:Number(allocated), files,directories,errors:[...errors].sort(),
    begin_monotonic_ns:Number(begin),end_monotonic_ns:Number(end),collection_wall_ns:Number(end-begin),
    basis:'regular_file_pathname_bytes; st_blocks_512_inode_union',exact_physical:false};
}

export async function main(configURL) {
  const config=JSON.parse(await fs.readFile(configURL,'utf8'));
  const args=process.argv.slice(2);
  let cancelled=null, child=null, killTimer=null;
  const signals={SIGTERM:15,SIGINT:2,SIGHUP:1};
  function cancel(signal) {
    cancelled=signal;
    if (child) {
      child.kill(signal);
      killTimer ??= setTimeout(()=>child?.kill('SIGKILL'),1000);
    }
  }
  for (const signal of Object.keys(signals)) process.on(signal,()=>cancel(signal));
  try {
    if (args[0]==='--sock' && args[1]===config.socket && args[2]==='checkpoint') {
      const result=await collectDirectory(config.root,()=>cancelled!==null);
      if (!cancelled) {
        const row={schema:config.schema,identity:config.identity,root:config.root,
          boundary:{command:'checkpoint',observer_pid:process.pid},boundary_position:'before_native_attempt',
          scope:'declared live task directory only; no checkpoint storage or scorer copies',
          quiescence:'original CLI boundary; no added process freeze',...result};
        const fd=await fs.open(config.ledger,constants.O_APPEND|constants.O_WRONLY|constants.O_NOFOLLOW);
        try {await fd.write(JSON.stringify(row)+'\n');} finally {await fd.close();}
      }
    }
  } catch(error) {
    if (!cancelled) process.stderr.write(`checkpoint-storage observer unavailable: ${error.code??error.name}\n`);
  }
  function exitWithSignal(signal) {
    process.removeAllListeners(signal);
    process.kill(process.pid, signal);
  }
  if (cancelled) {exitWithSignal(cancelled);return;}
  let childSignal=null;
  child=spawn(config.original,args,{stdio:'inherit'});
  await new Promise(resolve=>{
    child.once('error',()=>{process.exitCode=127;resolve();});
    child.once('exit',(code,signal)=>{childSignal=signal;process.exitCode=code??128+(signals[signal]??1);resolve();});
  });
  if (killTimer) clearTimeout(killTimer);
  if (cancelled || childSignal) exitWithSignal(cancelled ?? childSignal);
}
