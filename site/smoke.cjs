// Run with Node and a local Playwright installation. No device or network required.
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
  const url = pathToFileURL(path.join(__dirname, 'index.html')).href;
  try {
    for (const width of [320,390,768,1024,1440]) {
      const page = await browser.newPage({ viewport:{width,height:900}, reducedMotion:'reduce' });
      page.setDefaultTimeout(3500);
      const errors = [];
      page.on('pageerror', err => errors.push(err.message));
      await page.route(/^https?:/, route => route.abort());
      await page.goto(url);
      const over = await page.evaluate(() => [...document.querySelectorAll('body *')]
        .filter(el => el.clientWidth && el.scrollWidth > el.clientWidth+3 && getComputedStyle(el).overflowX === 'visible')
        .map(el => [el.className || el.tagName, el.scrollWidth-el.clientWidth]));
      console.log(width, 'overflow candidates', over);
      assert.deepEqual(errors, []);
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
      assert.equal(await page.locator('[data-pause]').isVisible(), false);
      assert.equal(await page.evaluate(() => document.getAnimations().length),0);
      if (process.env.PREVIEW) await page.screenshot({path:path.join(process.env.PREVIEW,'hero-'+width+'.png')});
      const photographs = [
        'assets/labyrinthine-circuit-board-lines-flickr-quapan.jpg',
        'assets/machine-places-components-on-a-circuit-board.jpg',
        'assets/circuit-board.jpg'
      ];
      for (const [i, src] of photographs.entries()) {
        await page.locator('[data-slide]').nth(i).click();
        const active = page.locator('.crossfade-slide.is-active');
        assert.equal(await active.getAttribute('src'), src);
        await page.waitForFunction(imageSrc => {
          const image = document.querySelector('.crossfade-slide.is-active');
          return image?.getAttribute('src') === imageSrc && image.complete && image.naturalWidth > 0;
        }, src);
      }
      const row = page.locator('[data-drag-row]');
      await row.focus();
      await page.keyboard.press('ArrowRight');
      await page.waitForFunction(() => document.querySelector('[data-drag-row]').scrollLeft > 0);
      await page.keyboard.press('ArrowLeft');
      await page.waitForFunction(() => document.querySelector('[data-drag-prev]').disabled);
      await page.getByRole('link',{name:/Try the simulator/}).click();
      assert.equal(page.url(),url+'#simulator');
      for (const op of ['es256','mldsa','totp']) {
        await page.locator('[data-sim-op='+op+']').click();
        for (const gate of ['ok','unpinned','nopresence','nouv']) {
          await page.locator('[data-sim-gate='+gate+']').press('Enter');
          assert.equal(await page.locator('#sim-state').innerText().then(t=>t.toLowerCase()), gate==='ok'?'allowed':'blocked');
          if (gate!=='ok') assert.equal(await page.locator('#sim-bytes').textContent(),'Not applicable');
        }
      }
      if (process.env.PREVIEW) await page.locator('#simulator').screenshot({path:path.join(process.env.PREVIEW,'sim-'+width+'.png')});
      await page.locator('[data-sim-op=spake]').click();
      assert.equal(await page.locator('[data-host-policy]').isVisible(),false);
      assert.equal(await page.locator('#sim-state').textContent(),'Pairing');
      await page.locator('[data-sim-op=totp]').click();
      assert.equal(await page.locator('#sim-state').textContent(),'Blocked');
      for(const href of await page.locator('a[href^="#"]').evaluateAll(els=>els.map(a=>a.hash))) {
        assert.equal(await page.locator(href).count(),1,href);
      }
      await page.emulateMedia({reducedMotion:'no-preference'});
      await page.locator('[data-pause]').click();
      await page.waitForFunction(() => document.querySelector('[data-crossfade]').classList.contains('running'));
      await page.locator('[data-pause]').click();
      assert.equal(await page.locator('[data-crossfade].running').count(),0);
      await page.emulateMedia({reducedMotion:'reduce'});
      assert.deepEqual(errors,[]);
      await page.close();
    }
    const page=await browser.newPage({javaScriptEnabled:false});
    await page.route(/^https?:/, route=>route.abort());
    await page.goto(url);
    assert(await page.locator('.sim-static').isVisible());
    assert(!(await page.locator('.sim-controls').isVisible()));
    assert(await page.locator('.proof-card').isVisible());
    console.log('Passed: keyboard, photos, approval gates, anchors, reduced motion, no JS.');
  } finally {
    await browser.close();
  }
})().catch(error => {console.error(error);process.exitCode=1;});
