const form = document.getElementById('audit-form');
const scanPanel = document.getElementById('scan-panel');
const scanList = document.getElementById('scan-list');
const resultPanel = document.getElementById('result-panel');
const verdictEl = document.getElementById('verdict');
const reasonsEl = document.getElementById('reasons');
const alertNoteEl = document.getElementById('alert-note');
const toggleBtn = document.getElementById('toggle-visibility');
const passwordInput = document.getElementById('password');

const STEP_LABELS = [
  'Scanning common-password wordlist',
  'Testing weak/keyboard patterns',
  'Testing email-derived variants',
  'Estimating entropy',
];

toggleBtn.addEventListener('click', () => {
  passwordInput.type = passwordInput.type === 'password' ? 'text' : 'password';
  toggleBtn.textContent = passwordInput.type === 'password' ? '◎' : '◉';
});

function renderScanSteps() {
  scanList.innerHTML = '';
  STEP_LABELS.forEach((label, i) => {
    const li = document.createElement('li');
    li.id = `step-${i}`;
    li.innerHTML = `<span class="dot"></span><span>${label}</span>`;
    scanList.appendChild(li);
  });
}

async function animateSteps() {
  // Purely visual pacing so the multithreaded backend work reads as a
  // live scan; the real result already comes back in one response.
  for (let i = 0; i < STEP_LABELS.length; i++) {
    const li = document.getElementById(`step-${i}`);
    li.classList.add('active');
    await new Promise((r) => setTimeout(r, 260));
  }
}

function markStepResult(index, hit) {
  const li = document.getElementById(`step-${index}`);
  li.classList.remove('active');
  li.classList.add(hit ? 'hit' : 'clear');
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();

  const password = passwordInput.value;
  const email = document.getElementById('email').value.trim();
  const submitBtn = form.querySelector('.run-btn');

  resultPanel.hidden = true;
  scanPanel.hidden = false;
  renderScanSteps();
  submitBtn.disabled = true;

  const [response] = await Promise.all([
    fetch('/api/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password, email }),
    }),
    animateSteps(),
  ]);

  const data = await response.json();
  submitBtn.disabled = false;

  if (!response.ok) {
    scanPanel.hidden = true;
    resultPanel.hidden = false;
    verdictEl.textContent = data.error || 'Something went wrong.';
    verdictEl.className = 'verdict weak';
    reasonsEl.innerHTML = '';
    alertNoteEl.textContent = '';
    return;
  }

  // order results back to the same order as STEP_LABELS
  const order = ['wordlist', 'weak_pattern', 'email_derived', 'entropy'];
  order.forEach((check, i) => {
    const r = data.results.find((x) => x.check === check);
    if (r) markStepResult(i, r.hit);
  });

  setTimeout(() => {
    scanPanel.hidden = true;
    resultPanel.hidden = false;

    const isWeak = data.verdict === 'WEAK';
    verdictEl.textContent = isWeak ? '⚠ VERDICT: WEAK' : '✓ VERDICT: NO ISSUES FOUND';
    verdictEl.className = 'verdict ' + (isWeak ? 'weak' : 'ok');

    reasonsEl.innerHTML = '';
    data.reasons.forEach((reason) => {
      const li = document.createElement('li');
      li.textContent = reason;
      reasonsEl.appendChild(li);
    });

    alertNoteEl.textContent = data.alert_sent
      ? 'An email alert was sent to the address provided.'
      : (isWeak && document.getElementById('email').value
          ? 'Email alerting is not configured on this server, so no alert was sent.'
          : '');
  }, 300);
});
