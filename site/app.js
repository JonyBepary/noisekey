// NoiseKey field guide. This preview never talks to a device or handles secrets.
(() => {
  const $ = selector => document.querySelector(selector);
  const all = selector => [...document.querySelectorAll(selector)];
  const motion = matchMedia('(prefers-reduced-motion: reduce)');
  const stage = $('[data-crossfade]');
  const slides = all('.crossfade-slide');
  const select = all('[data-slide]');
  const pause = $('[data-pause]');
  let current = 0, paused = false, visible = true, timer;

  function play() {
    clearTimeout(timer);
    const running = visible && !paused && !document.hidden && !motion.matches;
    stage.classList.toggle('running', running);
    pause.hidden = motion.matches;
    pause.textContent = paused ? 'Play' : 'Pause';
    pause.setAttribute('aria-label', paused ? 'Play photo sequence' : 'Pause photo sequence');
    if (running) timer = setTimeout(() => show((current + 1) % slides.length), 7000);
  }
  function show(index) {
    current = index;
    slides.forEach((slide, i) => {
      slide.classList.toggle('is-active', i === index);
      slide.setAttribute('aria-hidden', String(i !== index));
      select[i].setAttribute('aria-pressed', String(i === index));
    });
    $('[data-caption]').textContent = select[index].getAttribute('aria-label');
    play();
  }
  select.forEach((button, i) => button.addEventListener('click', () => {
    paused = true;
    show(i);
  }));
  pause.addEventListener('click', () => { paused = !paused; play(); });
  document.addEventListener('visibilitychange', play);
  motion.addEventListener('change', play);
  show(0);

  // Enhance only when the observer exists. No opacity trap if JS fails to load.
  if ('IntersectionObserver' in window) {
    const reveal = new IntersectionObserver(entries => {
      entries.forEach(({ target, isIntersecting }) => {
        if (!isIntersecting) return;
        target.classList.add('is-in');
        reveal.unobserve(target);
      });
    }, { rootMargin: '0px 0px 45px' });
    all('[data-reveal]').forEach(el => reveal.observe(el));
    new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; play(); }).observe(stage);
    document.documentElement.classList.add('js');
  }
  document.addEventListener('focusin', event => {
    for (let node = event.target; node; node = node.parentElement) {
      if (node.hasAttribute('data-reveal')) node.classList.add('is-in');
    }
  });

  const row = $('[data-drag-row]');
  const bar = $('[data-drag-bar]');
  const prev = $('[data-drag-prev]');
  const next = $('[data-drag-next]');
  const cards = all('.moment');
  function sync() {
    const max = row.scrollWidth - row.clientWidth;
    const x = Math.max(0, Math.min(max, row.scrollLeft));
    prev.disabled = x <= 1;
    next.disabled = x >= max - 1;
    bar.style.width = 100 * row.clientWidth / row.scrollWidth + '%';
    bar.style.transform = 'translateX(' + 100 * x / row.clientWidth + '%)';
  }
  function move(direction) {
    const max = row.scrollWidth - row.clientWidth;
    const points = cards.map(card => Math.min(max, card.offsetLeft - cards[0].offsetLeft));
    const x = row.scrollLeft;
    const target = direction > 0 ? points.find(p => p > x + 1) ?? max
      : points.reverse().find(p => p < x - 1) ?? 0;
    row.scrollTo({ left: target, behavior: motion.matches ? 'instant' : 'smooth' });
  }
  prev.onclick = () => move(-1);
  next.onclick = () => move(1);
  row.addEventListener('keydown', event => {
    if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
      event.preventDefault();
      move(event.key === 'ArrowRight' ? 1 : -1);
    }
  });
  row.addEventListener('scroll', sync, { passive: true });
  window.addEventListener('resize', sync);
  sync();

  // Illustration of core-fsm under alwaysUv; commissioning is a separate protocol.
  const examples = {
    es256: ['ES256 assertion allowed', 'The paired host has approval and verification. The key can sign a passkey assertion.', '164 B', '1 RX + 1 TX'],
    mldsa: ['ML-DSA-44 assertion allowed', 'The larger post-quantum signature takes multiple notifications to return.', '3,712 B', '1 RX + 16 TX'],
    totp: ['Code request allowed', 'The device computes a time-based code. This is not a passkey signature.', '64 B', '1 RX + 1 TX'],
    spake: ['Pairing exchange', 'A new companion uses a valid single-use code during the five-minute pairing window. This separate exchange does not sign in to a site.', '1,420 B', '6 RX + 6 TX']
  };
  const gates = {
    unpinned: ['Unknown peer', 'The requesting host is not on the device’s paired list.', 'Peer not pinned'],
    nopresence: ['Approval required', 'The paired host has not approved this operation.', 'Missing approval'],
    nouv: ['Verification required', 'With alwaysUv enabled, approval alone is not enough.', 'Missing verification']
  };
  const output = $('.sim-output');
  let op = 'es256', gate = 'ok';
  function update() {
    const pairing = op === 'spake';
    const rejected = !pairing && gates[gate];
    const [title, summary, bytes, chunks] = examples[op];
    $('[data-host-policy]').hidden = pairing;
    $('#sim-verdict').textContent = rejected ? rejected[0] : title;
    $('#sim-summary').textContent = rejected ? rejected[1] : summary;
    $('#sim-bytes').textContent = rejected ? 'Not applicable' : bytes;
    $('#sim-chunks').textContent = rejected ? 'Not applicable' : chunks;
    $('#sim-noise').textContent = pairing ? 'SPAKE2+ setup' : gate === 'unpinned' ? 'Not paired' : 'Paired host';
    $('#sim-led').textContent = rejected ? rejected[2] : pairing ? 'Valid setup code assumed' : 'Approval + verification';
    output.dataset.result = rejected ? 'blocked' : pairing ? 'setup' : 'allowed';
    $('#sim-state').textContent = rejected ? 'Blocked' : pairing ? 'Pairing' : 'Allowed';
    if (!motion.matches && output.animate) {
      output.animate([{ opacity: 0.75, transform: 'translateY(4px)' }, { opacity: 1, transform: 'none' }], { duration: 230, easing: 'ease-out' });
    }
  }
  ['op','gate'].forEach(group => {
    const buttons = all('[data-sim-' + group + ']');
    buttons.forEach(btn => btn.addEventListener('click', () => {
      if (group === 'op') op = btn.dataset.simOp;
      else gate = btn.dataset.simGate;
      buttons.forEach(b => b.setAttribute('aria-pressed', String(b === btn)));
      update();
    }));
  });
  update();
  document.documentElement.classList.add('interactive');
})();
