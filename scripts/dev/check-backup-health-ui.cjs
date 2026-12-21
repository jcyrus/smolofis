// Run against auth::tests::browser_fixture with a synthetic directory.
// Use the real signed-in endpoint and replace only the sample and fixture clock.
const { chromium } = require(process.env.SMOLOFIS_PLAYWRIGHT_MODULE || 'playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const origin = fs.readFileSync(process.env.SMOLOFIS_AUTH_BROWSER_ORIGIN_FILE, 'utf8').trim();
const row = '[data-office-service="backup"]';
const alerts = '[data-office-service="alerts"]';

async function exercise(browser, width, colorScheme) {
  const context = await browser.newContext({viewport: {width, height: 870}, colorScheme});
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  let label = 'Overdue';
  await page.route('**/api/console/service-health', async route => {
    if (!label) return route.abort('failed');
    const response = await route.fetch();
    const payload = await response.json();
    payload.state.updated_at = Date.now() / 1000;
    const backup = payload.checks.find(item => item.id === 'backup');
    const delivery = payload.checks.find(item => item.id === 'alerts');
    const overdue = label === 'Overdue';
    Object.assign(backup, {label, health: overdue ? 'offline' : 'online', detail: overdue
      ? 'Last successful recovery point is 42h 9m old. Age limit is 36h. Create and verify a fresh recovery point.'
      : 'Last successful recovery point is 1h 0m old. Age limit is 36h. The last scheduled job verified both copies.'});
    Object.assign(delivery, overdue
      ? {label:'Delivery failed', health:'offline', detail:'The receiver did not confirm the last alert. Check connectivity and receiver settings. Delivery failed 5m ago. Last accepted 1h 30m ago.'}
      : {label:'Accepted', health:'online', detail:'The receiver acknowledged the last scheduled alert. Last accepted 5m ago.'});
    await route.fulfill({json: payload});
  });
  await page.goto(origin + '/auth/login');
  await page.locator('[name=username]').fill('admin');
  await page.locator('[name=password]').fill('correct');
  await page.getByRole('button', {name:'Sign in', exact:true}).click();
  await page.goto(origin + '/console');
  const check = async (text, health) => {
    await page.locator(row + ' [data-office-status]').filter({hasText:text}).waitFor();
    assert.equal(await page.locator(row).getAttribute('data-health'), health);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  };
  await check('Overdue', 'offline');
  assert.equal(await page.locator(alerts + ' [data-office-status]').innerText(), 'Delivery failed');
  assert.match(await page.locator(alerts + ' [data-office-detail]').innerText(), /Last accepted/);
  assert.match(await page.locator(row + ' [data-office-detail]').textContent(), /36h/);
  if (process.env.BACKUP_SCREENSHOTS) {
    await page.locator('.backup-summary').evaluate(node => node.scrollIntoView({block:'center', behavior:'instant'}));
    await page.locator('.backup-summary').screenshot({path: process.env.BACKUP_SCREENSHOTS + '/home-' + width + '.png'});
  }
  label = '';
  await check('Unavailable', 'unknown');
  assert.equal(await page.locator(alerts).getAttribute('data-health'), 'unknown');
  label = 'Verified';
  await page.locator(row + ' a').click();
  await check('Verified', 'online');
  assert.equal(await page.locator(alerts + ' [data-office-status]').innerText(), 'Accepted');
  await page.locator(alerts + ' summary').click();
  assert.match(await page.locator(alerts + ' [data-office-detail]').innerText(), /acknowledged/);
  await page.locator(row + ' summary').click();
  assert.match(await page.locator(row + ' [data-office-detail]').innerText(), /verified both/);
  label = 'Overdue';
  await page.locator('.page-header [data-refresh]').click();
  await check('Overdue', 'offline');
  assert.equal(await page.locator(alerts).getAttribute('data-health'), 'offline');
  assert.match(await page.locator(alerts + ' [data-office-detail]').innerText(), /Last accepted/);
  assert.deepEqual(errors, []);
  await context.close();
  console.log('PASS: backup status, lost connection and refresh at ' + width + 'px in ' + colorScheme + ' mode');
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.SMOLOFIS_BROWSER_EXECUTABLE});
  try {
    await Promise.all([[1280, 'light'], [390, 'dark'], [320, 'light']].map(([width, theme]) =>
      exercise(browser, width, theme)));
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
