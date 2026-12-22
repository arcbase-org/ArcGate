// Drives the web interface of a running router in a real browser.
// Usage: node tests/ui.js <url> <password> <lan client name>   (needs Playwright)
// Prints one "ok"/"FAIL" line per check, like tests/vm.py.
const { chromium } = require('playwright');
const [url, password, client] = process.argv.slice(2);
const check = (name, cond, detail) => console.log((cond ? 'ok   ' : 'FAIL ') + name + (detail ? `  [${detail}]` : ''));

(async () => {
  const browser = await chromium.launch();
  const page = await (await browser.newContext({ locale: 'en-US', viewport: { width: 1280, height: 900 } })).newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  try {
    await page.goto(url);
    await page.fill('input[type=password]', password);
    await page.keyboard.press('Enter');
    await page.waitForSelector('nav.side', { timeout: 10000 });
    const inet = await page.locator('section.card:has(h3:text-is("Internet"))').textContent({ timeout: 5000 });
    check('web: overview shows the uplink', inet.includes('Connected'), inet.replace(/\s+/g, ' ').slice(0, 80));
    // Rates need two samples, two seconds apart.
    const drawn = await page.waitForFunction(() => document.querySelectorAll('.chart svg path').length === 2, null, { timeout: 15000 }).then(() => true, () => false);
    check('web: traffic chart draws download and upload', drawn);

    await page.goto(url + '#devices');
    check('web: devices list the LAN client', await page.locator(`tr:has-text("${client}")`).count() === 1);

    await page.goto(url + '#firewall');
    await page.click('text=Add port forward');
    const d = page.locator('dialog');
    await d.locator('input').first().fill('from-ui');
    await d.locator('input').nth(1).fill('8444');
    const dev = d.locator('select').nth(1);
    await dev.selectOption(await dev.locator('option', { hasText: client }).getAttribute('value'));
    await d.locator('input').last().fill('8080');
    await d.locator('button.primary').click();
    // Saved, applied, and the router is back.
    await page.waitForSelector('tr:has-text("from-ui")', { timeout: 10000 });
    await page.waitForTimeout(500);
    await page.waitForFunction(() => !document.querySelector('.applybar'), null, { timeout: 20000 });
    check('web: port forward added and applied', await page.locator('tr:has-text("from-ui")').count() === 1);
  } catch (e) {
    check('web: interface works', false, e.message.split('\n')[0]);
  }
  check('web: no script errors', !errors.length, errors.join('; '));
  await browser.close();
})();
