/** Test-only public SDK host. No model loop or simulated native tool output. */
import {readFile} from 'node:fs/promises';
import {createInterface} from 'node:readline';
import {createAgentSession,DefaultResourceLoader,ModelRuntime,SessionManager,SettingsManager} from '../../pi/node_modules/@earendil-works/pi-coding-agent/dist/index.js';
const config=JSON.parse(await readFile(process.argv[2],'utf8'));
const output=value=>process.stdout.write(JSON.stringify(value)+'\n');
console.log=(...values)=>console.error(...values);
const settings=SettingsManager.inMemory({cacheWarming:'off',retry:{enabled:false,provider:{maxRetries:0}},compaction:{enabled:false}});
const runtime=await ModelRuntime.create({modelsPath:null,refreshOnCreate:false,allowModelNetwork:false,authPath:config.sessionDir+'/auth.json'});
runtime.registerProvider(config.model.provider,{baseUrl:config.model.baseUrl,api:config.model.api,apiKey:'fixture-only',models:[{id:'fixture',name:'fixture',reasoning:false,input:['text'],contextWindow:32000,maxTokens:1000,cost:{input:0,output:0,cacheRead:0,cacheWrite:0}}]});
const loader=new DefaultResourceLoader({cwd:config.cwd,agentDir:config.sessionDir,settingsManager:settings,noExtensions:true,noSkills:true,noPromptTemplates:true,additionalExtensionPaths:[...config.extensions,new URL('../../pi/node_modules/pi-codex-goal/extensions/index.ts',import.meta.url).pathname]});
await loader.reload();if(loader.getExtensions().errors.length)throw new Error(JSON.stringify(loader.getExtensions().errors));
const {session}=await createAgentSession({cwd:config.cwd,agentDir:config.sessionDir,modelRuntime:runtime,model:runtime.getModel(config.model.provider,'fixture'),thinkingLevel:'off',tools:['read','bash','write','edit','create_goal','get_goal','update_goal'],resourceLoader:loader,settingsManager:settings,sessionManager:SessionManager.create(config.cwd,config.sessionDir)});
session.agent.toolExecution='sequential';
await session.bindExtensions({mode:'rpc',onError:error=>output({type:'event',event:'extension.error',error})});
const goal=async(name,args={})=>(await session.extensionRunner.getToolDefinition(name).execute('control',args,undefined,undefined,session.extensionRunner.createContext())).details;
const lines=createInterface({input:process.stdin});output({type:'ready'});
lines.on('line',line=>{const command=JSON.parse(line);void(async()=>{
 let result;
 if(command.op==='goal.create')result=await goal('create_goal',command.args);
 else if(command.op==='prompt'){await session.prompt(command.args.text);await session.waitForIdle();result={nativeGoal:await goal('get_goal'),settled:session.isIdle};}
 else if(command.op==='shutdown'){await session.abort();await session.extensionRunner.emit({type:'session_shutdown',reason:'quit'});session.dispose();result={};}
 else throw new Error('unsupported test operation');
 output({type:'response',id:command.id,ok:true,result});if(command.op==='shutdown'){lines.close();process.stdin.pause();}
})().catch(error=>output({type:'response',id:command.id,ok:false,error:String(error)}));});
