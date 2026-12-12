const assert=require('assert/strict');
const {execFileSync}=require('child_process');
const path=require('path');

const reason='A notification was committed for live read synchronization.';
const timeout=8000; // Shorter than the shell's polling fallback.

async function expectUnread(page,count){
  await page.waitForFunction(n=>document.querySelector('#notification-button')
    .getAttribute('aria-label').split(', ')[1]===n+' unread',count,{timeout});
}

module.exports=async(first,data)=>{
  const origin=new URL(first.url()).origin;
  const signedIn=first.context();
  const other=await signedIn.browser().newContext({viewport:{width:768,height:900}});
  try{
    const second=await other.newPage();
    const login=await second.request.post(origin+'/api/login',{
      data:{username:'admin',password:'ui-test-password-long'},
    });
    assert.equal(login.status(),200);
    const token=async context=>(await context.cookies(origin)).find(cookie=>cookie.name==='mrpatchy')?.value;
    const firstToken=await token(signedIn),secondToken=await token(other);
    assert.ok(firstToken&&secondToken);
    assert.ok(firstToken!==secondToken,'each browser context has its own authenticated session');

    await second.goto(origin);
    for(const page of [first,second]){
      await page.locator('#notification-sync[data-state=live]').waitFor({state:'attached',timeout});
      await expectUnread(page,0);
    }
    // Publish via the normal storage interface on a separate process.
    execFileSync(process.env.PYTHON||'python',['-c',`
from app.db import Session
from app.notifications import publish
with Session.begin() as session:
    publish(session, source='operations', kind='attention', subject_type='job',
            subject_id='ui-read-synchronization', subject_revision='fixture-1',
            severity='medium', reason=${JSON.stringify(reason)}, deep_link='#activity')
`],{cwd:path.resolve(__dirname,'..'),env:{...process.env,DATA_DIR:data},timeout:10000});

    await Promise.all([expectUnread(first,1),expectUnread(second,1)]);
    await first.locator('#notification-button').click();
    const item=first.locator('#notification-panel .notification-item').filter({hasText:reason});
    await item.getByRole('button',{name:'Mark read',exact:true}).click();
    // The other context does not navigate, refresh or invoke a test API.
    await Promise.all([expectUnread(first,0),expectUnread(second,0)]);
    await first.getByRole('button',{name:'Close notifications'}).click();
  }finally{
    await other.close();
  }
};
