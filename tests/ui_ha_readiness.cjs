const assert=require('assert/strict');
// Read-only HA readiness block inside the deployment-health summary (issue #1974).
module.exports=async(page,capture)=>{
 const counts=(o={})=>({offline:0,degraded:0,unknown:0,maintenance:0,healthy:0,...o});
 let drill=null;
 let hosts={controllers:{declared_hosts:1,undeclared_instances:0,complete:true},workers:{declared_hosts:0,undeclared_instances:1,complete:false},source:'declared',verified:false};
 const summary=route=>route.fulfill({json:{generated_at:Date.now()/1000,states:['offline','degraded','unknown','maintenance','healthy'],
  overall:{state:'healthy',reason:'Every counted controller, worker and endpoint agent reports healthy. Readiness is not assessed.'},
  components:{controllers:{counts:counts({healthy:2}),total:2,state:'healthy',source:'registrations',gaps:[],error:null},
   workers:{counts:counts({healthy:1}),total:1,state:'healthy',source:'registrations',gaps:[],error:null},
   endpoint_agents:{counts:counts(),total:0,state:null,source:'servers',gaps:[],error:null}},gaps:[],
  ha_readiness:{ha_supported:false,mode:'split_controller_workers',mode_text:'Split deployment: controller with separate worker processes on MySQL.',database:'mysql',
   instances:{controllers:2,workers:1},hosts,
   unsupported:[{id:'controller_failover',text:'No controller failover: a second controller is not a supported standby or active peer.'},{id:'redundant_ingress',text:'No redundant ingress: Caddy/TLS runs on one controller host.'},
    {id:'database_ha',text:'Database high availability is not verified: MySQL replication, routing and failover are not checked.'},{id:'failure_drill',text:'<img src=x onerror="window.__haInjected=true">'}],
   recovery_drill:drill,recovery_drill_text:drill?'x':'No recovery drill receipt is recorded.',
   gaps:['Host identities are declared by each process through MRPATCHY_HOST_ID and never verified. Several instances may share one host, instances on one host are not host redundancy, and distinct declared hosts are not proof of independent failure domains.']}}});
 await page.route('**/api/operations/deployment-health',summary);
 try{
  await page.goto(new URL('/#activity/workers',page.url()).href);
  const block=page.locator('#deployment-health #ha-readiness');
  await block.waitFor();
  await block.getByText('Not supported.',{exact:true}).waitFor();
  await block.getByText('Split deployment: controller with separate worker processes on MySQL.',{exact:false}).waitFor();
  await block.getByText('Reporting instances: 2 controllers, 1 separate workers. Distinct declared hosts: 1 controller, at least 0 worker (declared, not verified).',{exact:true}).waitFor();
  assert.equal(await block.locator('.ha-unsupported li').count(),4);
  await block.getByText('No recovery drill receipt is recorded.',{exact:true}).waitFor();
  await block.getByText('instances on one host are not host redundancy',{exact:false}).waitFor();
  assert.equal(await block.locator('img').count(),0);assert.equal(await page.evaluate(()=>window.__haInjected),undefined);
  for(const width of [320,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('ha-readiness-'+width);}
  drill={completed:Date.now()/1000-3*86400,age_seconds:3*86400};hosts={controllers:null,workers:{declared_hosts:'2'},source:'declared'};
  await page.reload();await block.waitFor();
  await block.getByText('Distinct declared hosts: unknown controller, unknown worker (declared, not verified).',{exact:false}).waitFor();
  await block.getByText('Latest recovery drill receipt: 3 days old',{exact:false}).waitFor();
  await block.getByText('It is an operator attestation, not an HA failure drill.',{exact:false}).waitFor();
 }finally{await page.unroute('**/api/operations/deployment-health',summary);await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('/#activity',page.url()).href);}
};
