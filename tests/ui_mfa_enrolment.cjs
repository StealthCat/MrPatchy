const assert=require('assert/strict');
// The code that confirms a new authenticator is spent, so the forced sign-in must ask for the next one (#3434).
// The identity calls are answered locally: the shared UI account keeps signing in without MFA.
module.exports=async function mfaEnrolmentUI(page){
  await page.route('**/api/identity/mfa',route=>route.fulfill({json:{secret:'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',uri:'otpauth://totp/MrPatchy:admin'}}));
  await page.route('**/api/identity/mfa/confirm',route=>route.fulfill({json:{ok:true,sign_in_again:true}}));
  try{
    await page.locator('#account-button').click();
    await page.locator('#account-form [name=password]').fill('ui-test-password-long');
    await page.getByRole('button',{name:'Set up authenticator MFA',exact:true}).click();
    await page.locator('#otp-confirm [name=otp]').fill('123456');
    await page.getByRole('button',{name:'Enable MFA',exact:true}).click();
    const button=page.getByRole('button',{name:'Open your workspace'});
    await button.waitFor();
    const reason=page.locator('#login-error');
    assert.equal(await reason.getAttribute('role'),'alert');
    const text=await reason.textContent();
    assert.match(text,/Two-factor sign-in enabled/);
    assert.match(text,/next code from your authenticator/);
    assert.match(text,/will not be accepted again/);
    const box=await reason.boundingBox(),viewport=page.viewportSize();
    assert.ok(box&&box.x>=0&&box.x+box.width<=viewport.width,'the sign-in reason fits the viewport');
    await page.locator('#login-form [name=username]').fill('admin');
    await page.locator('#login-form [name=password]').fill('ui-test-password-long');
    await button.click();
    await page.getByRole('heading',{name:'Fleet overview'}).waitFor();
    assert.equal(await reason.textContent(),'');
  }finally{
    await page.unroute('**/api/identity/mfa');await page.unroute('**/api/identity/mfa/confirm');
  }
};
