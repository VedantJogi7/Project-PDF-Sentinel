/**
 * PDF SENTINEL — PREMIUM CLIENT ANIMATION ENGINE v3
 * Particle System • Scroll Reveal • Count-Up • Live Telemetry • Micro-interactions
 */

document.addEventListener('DOMContentLoaded', () => {
  initParticleCanvas();
  initScrollReveal();
  initCountUp();
  initLiveCounterPolling();
  initNavScrollEffect();
  initMicroInteractions();
  init3DCardTilt();
  initInteractiveThreatSimulator();
  initHexStreamAnimation();
});

/* =====================================================================
   1. PARTICLE CANVAS SYSTEM
   ===================================================================== */
function initParticleCanvas() {
  const canvas = document.getElementById('particle-canvas');
  if (!canvas) return;

  const ctx = canvas.getContext('2d');
  let particles = [];
  let animationId;
  let W, H;

  function resize() {
    W = canvas.width  = window.innerWidth;
    H = canvas.height = window.innerHeight;
  }

  resize();
  window.addEventListener('resize', resize);

  const PARTICLE_COUNT = Math.min(60, Math.floor(window.innerWidth / 22));
  const COLORS = [
    'rgba(0, 229, 255, VAL)',
    'rgba(139, 92, 246, VAL)',
    'rgba(236, 72, 153, VAL)',
    'rgba(0, 255, 136, VAL)',
  ];

  class Particle {
    constructor() { this.reset(true); }

    reset(initial = false) {
      this.x = Math.random() * W;
      this.y = initial ? Math.random() * H : H + 10;
      this.r = Math.random() * 1.8 + 0.3;
      this.vx = (Math.random() - 0.5) * 0.3;
      this.vy = -(Math.random() * 0.5 + 0.2);
      this.alpha = Math.random() * 0.5 + 0.1;
      this.maxAlpha = this.alpha;
      this.color = COLORS[Math.floor(Math.random() * COLORS.length)];
      this.life = 0;
      this.maxLife = Math.random() * 300 + 200;
      this.twinkle = Math.random() * Math.PI * 2;
      this.twinkleSpeed = Math.random() * 0.04 + 0.01;
    }

    update() {
      this.x  += this.vx;
      this.y  += this.vy;
      this.life++;
      this.twinkle += this.twinkleSpeed;

      // Fade in/out
      const progress = this.life / this.maxLife;
      if (progress < 0.15) {
        this.alpha = this.maxAlpha * (progress / 0.15);
      } else if (progress > 0.8) {
        this.alpha = this.maxAlpha * (1 - (progress - 0.8) / 0.2);
      } else {
        this.alpha = this.maxAlpha * (0.7 + 0.3 * Math.sin(this.twinkle));
      }

      if (this.life >= this.maxLife || this.y < -10) this.reset();
    }

    draw() {
      const col = this.color.replace('VAL', this.alpha.toFixed(2));
      ctx.beginPath();
      ctx.arc(this.x, this.y, this.r, 0, Math.PI * 2);
      ctx.fillStyle = col;
      ctx.fill();

      // Glow
      ctx.beginPath();
      ctx.arc(this.x, this.y, this.r * 3, 0, Math.PI * 2);
      const glow = ctx.createRadialGradient(this.x, this.y, 0, this.x, this.y, this.r * 3);
      glow.addColorStop(0, this.color.replace('VAL', (this.alpha * 0.3).toFixed(2)));
      glow.addColorStop(1, 'rgba(0,0,0,0)');
      ctx.fillStyle = glow;
      ctx.fill();
    }
  }

  // Connection lines between close particles
  function drawConnections() {
    const maxDist = 120;
    for (let i = 0; i < particles.length; i++) {
      for (let j = i + 1; j < particles.length; j++) {
        const dx = particles[i].x - particles[j].x;
        const dy = particles[i].y - particles[j].y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < maxDist) {
          const opacity = (1 - dist / maxDist) * 0.08;
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(particles[j].x, particles[j].y);
          ctx.strokeStyle = `rgba(0, 229, 255, ${opacity})`;
          ctx.lineWidth = 0.5;
          ctx.stroke();
        }
      }
    }
  }

  // Create particles
  for (let i = 0; i < PARTICLE_COUNT; i++) {
    particles.push(new Particle());
  }

  function animate() {
    ctx.clearRect(0, 0, W, H);
    drawConnections();
    particles.forEach(p => { p.update(); p.draw(); });
    animationId = requestAnimationFrame(animate);
  }

  animate();
}

/* =====================================================================
   2. SCROLL REVEAL — INTERSECTION OBSERVER
   ===================================================================== */
function initScrollReveal() {
  const targets = document.querySelectorAll('[data-reveal]');
  if (!targets.length) return;

  const observer = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-visible');
          observer.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.08, rootMargin: '0px 0px -40px 0px' }
  );

  targets.forEach(el => observer.observe(el));
}

/* =====================================================================
   3. COUNT-UP NUMBER ANIMATION
   ===================================================================== */
function initCountUp() {
  const countElements = document.querySelectorAll('.count-up');
  if (!countElements.length) return;

  const observer = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting && !entry.target.dataset.counted) {
          entry.target.dataset.counted = 'true';
          runCountUp(entry.target);
        }
      });
    },
    { threshold: 0.1 }
  );

  countElements.forEach(el => observer.observe(el));
}

function runCountUp(el) {
  const target = parseFloat(el.dataset.target || el.innerText);
  const isFloat = el.dataset.target && el.dataset.target.includes('.');
  const decimals = isFloat ? 2 : 0;
  const suffix = el.dataset.suffix || '';
  const duration = 1600;
  const startTime = performance.now();

  function updateCount(currentTime) {
    const elapsed = currentTime - startTime;
    const progress = Math.min(elapsed / duration, 1);
    // Ease out expo
    const eased = progress === 1 ? 1 : 1 - Math.pow(2, -10 * progress);
    const currentVal = eased * target;
    el.innerText = currentVal.toFixed(decimals) + suffix;

    if (progress < 1) {
      requestAnimationFrame(updateCount);
    } else {
      el.innerText = target.toFixed(decimals) + suffix;
    }
  }

  requestAnimationFrame(updateCount);
}

/* =====================================================================
   4. LIVE COUNTER POLLING
   ===================================================================== */
function initLiveCounterPolling() {
  const counterEl = document.getElementById('live-scans-counter');
  if (!counterEl) return;

  async function fetchLiveCount() {
    try {
      const res = await fetch('/api/live-stats');
      if (res.ok) {
        const data = await res.json();
        const current = parseInt(counterEl.innerText.replace(/[^0-9]/g, '')) || 0;
        if (data.total_scans !== current) {
          counterEl.dataset.target = data.total_scans;
          runCountUp(counterEl);
        }
      }
    } catch (err) {
      console.warn('Live stats fetch error:', err);
    }
  }

  setInterval(fetchLiveCount, 10000);
}

/* =====================================================================
   5. NAV SCROLL EFFECT
   ===================================================================== */
function initNavScrollEffect() {
  const nav = document.querySelector('.site-nav');
  if (!nav) return;

  let lastScroll = 0;

  window.addEventListener('scroll', () => {
    const scrollY = window.scrollY;
    if (scrollY > 20) {
      nav.style.borderColor = 'rgba(0, 229, 255, 0.18)';
    } else {
      nav.style.borderColor = '';
    }
    lastScroll = scrollY;
  }, { passive: true });
}

/* =====================================================================
   6. MICRO-INTERACTIONS
   ===================================================================== */
function initMicroInteractions() {
  // Button ripple effect
  document.querySelectorAll('.btn').forEach(btn => {
    btn.addEventListener('click', function (e) {
      const ripple = document.createElement('span');
      const rect = this.getBoundingClientRect();
      const size = Math.max(rect.width, rect.height) * 2;
      const x = e.clientX - rect.left - size / 2;
      const y = e.clientY - rect.top  - size / 2;

      Object.assign(ripple.style, {
        position: 'absolute',
        width:  size + 'px',
        height: size + 'px',
        left:   x + 'px',
        top:    y + 'px',
        borderRadius: '50%',
        background: 'rgba(255, 255, 255, 0.15)',
        transform: 'scale(0)',
        animation: 'rippleAnim 0.5s linear',
        pointerEvents: 'none',
      });

      this.style.position = this.style.position || 'relative';
      this.style.overflow = 'hidden';
      this.appendChild(ripple);
      setTimeout(() => ripple.remove(), 600);
    });
  });

  // Inject ripple keyframe once
  if (!document.getElementById('ripple-style')) {
    const style = document.createElement('style');
    style.id = 'ripple-style';
    style.textContent = `
      @keyframes rippleAnim {
        to { transform: scale(1); opacity: 0; }
      }
    `;
    document.head.appendChild(style);
  }

  // Form input glow label effect
  document.querySelectorAll('.form-control').forEach(input => {
    const label = input.closest('.form-group')?.querySelector('.form-label');
    input.addEventListener('focus', () => {
      if (label) label.style.color = 'var(--cyan)';
    });
    input.addEventListener('blur', () => {
      if (label) label.style.color = '';
    });
  });

  // Feature tag stagger on hover (home page)
  document.querySelectorAll('.features-categories .glass-card').forEach(card => {
    const tags = card.querySelectorAll('.feature-tag');
    tags.forEach((tag, i) => {
      tag.style.transitionDelay = (i * 0.03) + 's';
    });
  });
}

/* =====================================================================
   7. 3D PERSPECTIVE CARD TILT EFFECT
   ===================================================================== */
function init3DCardTilt() {
  const cards = document.querySelectorAll('.card-hover-lift, .pipeline-stage-node, .sim-container');
  if (!cards.length) return;

  cards.forEach(card => {
    card.addEventListener('mousemove', (e) => {
      const rect = card.getBoundingClientRect();
      const x = e.clientX - rect.left;
      const y = e.clientY - rect.top;
      
      const centerX = rect.width / 2;
      const centerY = rect.height / 2;
      
      const rotateX = ((y - centerY) / centerY) * -5;
      const rotateY = ((x - centerX) / centerX) * 5;

      card.style.transform = `perspective(1000px) rotateX(${rotateX.toFixed(2)}deg) rotateY(${rotateY.toFixed(2)}deg) translateY(-4px)`;
    });

    card.addEventListener('mouseleave', () => {
      card.style.transform = '';
    });
  });
}

/* =====================================================================
   8. INTERACTIVE PIPELINE THREAT SIMULATOR
   ===================================================================== */
function initInteractiveThreatSimulator() {
  const presetBtns = document.querySelectorAll('.sim-preset-btn');
  if (!presetBtns.length) return;

  const presets = {
    launch: {
      verdict: 'MALICIOUS / HIGH RISK',
      isMalicious: true,
      confidence: 99.52,
      latency: 0.21,
      filename: 'invoice_exp_2026.pdf',
      sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
      chips: [
        { label: '/Launch (1)', trigger: true },
        { label: '/EmbeddedFile (1)', trigger: true },
        { label: '/OpenAction (1)', trigger: true },
        { label: 'Hex-Decoded: #4caunch', trigger: true },
        { label: 'pdfsize: 42.8 KB', trigger: false },
        { label: 'pages: 1', trigger: false },
        { label: 'obj: 14', trigger: false },
        { label: 'isEncrypted: 0', trigger: false },
      ],
      title: 'T1204.002: Malicious File Execution via /Launch',
      desc: 'Contains high-severity /Launch object obfuscated with hex-encoding (#4caunch). Triggers command shell execution upon document render without user consent. Corroborated by Evidence Fusion Engine.'
    },
    openaction: {
      verdict: 'MALICIOUS / HIGH RISK',
      isMalicious: true,
      confidence: 99.41,
      latency: 0.24,
      filename: 'statement_march.pdf',
      sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      chips: [
        { label: '/OpenAction (1)', trigger: true },
        { label: '/JavaScript (1)', trigger: true },
        { label: '/JS (1)', trigger: true },
        { label: 'pdfsize: 61.2 KB', trigger: false },
        { label: 'pages: 2', trigger: false },
        { label: 'stream: 6', trigger: false },
        { label: 'endstream: 6', trigger: false },
      ],
      title: 'T1059.007: Silent JavaScript Payload via /OpenAction',
      desc: 'Automatic execution hook (/OpenAction) tied to embedded JavaScript stream. Performs client environment fingerprinting and attempts heap spraying in older PDF rendering engines.'
    },
    jbig2: {
      verdict: 'MALICIOUS / ZERO-CLICK',
      isMalicious: true,
      confidence: 99.88,
      latency: 0.19,
      filename: 'telecom_notice_update.pdf',
      sha256: '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
      chips: [
        { label: '/JBIG2Decode (1)', trigger: true },
        { label: '/AA (2)', trigger: true },
        { label: 'stream: 12', trigger: false },
        { label: 'xref Length: 48', trigger: false },
        { label: 'Colors: >2^24', trigger: false },
      ],
      title: 'T1203: Exploitation for Client Execution (/JBIG2Decode)',
      desc: 'Exploits memory corruption vulnerability in JBIG2 segment parsing (Pegasus zero-click vector). Overflows integer buffers to achieve arbitrary memory read/write.'
    },
    clean: {
      verdict: 'SAFE / BENIGN DOCUMENT',
      isMalicious: false,
      confidence: 99.65,
      latency: 0.22,
      filename: 'annual_report_2026.pdf',
      sha256: '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae',
      chips: [
        { label: '/OpenAction (0)', trigger: false, clean: true },
        { label: '/Launch (0)', trigger: false, clean: true },
        { label: '/JavaScript (0)', trigger: false, clean: true },
        { label: '/JBIG2Decode (0)', trigger: false, clean: true },
        { label: 'pdfsize: 320 KB', trigger: false },
        { label: 'pages: 14', trigger: false },
        { label: 'text: Yes', trigger: false },
        { label: 'header: %PDF-1.7', trigger: false },
      ],
      title: 'Standard Enterprise PDF — No Exploit Triggers',
      desc: 'Zero decisive threat markers detected. All structural tables (xref, trailer, obj, endobj) conform to ISO 32000 standard with authentic author metadata. Corroborated by zero-FP Evidence Fusion.'
    }
  };

  const verdictEl = document.getElementById('sim-verdict-display');
  const confEl = document.getElementById('sim-conf-display');
  const latEl = document.getElementById('sim-latency-display');
  const fileEl = document.getElementById('sim-file-display');
  const chipsContainer = document.getElementById('sim-chips-container');
  const titleEl = document.getElementById('sim-reason-title');
  const descEl = document.getElementById('sim-reason-desc');
  const radarBlipDanger = document.getElementById('sim-radar-blip-danger');
  const radarBlipSafe = document.getElementById('sim-radar-blip-safe');

  presetBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      const type = btn.dataset.preset;
      const data = presets[type];
      if (!data) return;

      presetBtns.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');

      if (verdictEl) {
        verdictEl.className = 'sim-verdict-tag ' + (data.isMalicious ? 'sim-verdict-danger' : 'sim-verdict-safe');
        verdictEl.innerHTML = `
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
            ${data.isMalicious ? '<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>' : '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>'}
          </svg>
          ${data.verdict}
        `;
      }

      if (confEl) confEl.innerText = data.confidence.toFixed(2) + '%';
      if (latEl) latEl.innerText = data.latency.toFixed(2) + ' ms';
      if (fileEl) fileEl.innerText = data.filename;

      if (radarBlipDanger) radarBlipDanger.style.display = data.isMalicious ? 'block' : 'none';
      if (radarBlipSafe) radarBlipSafe.style.display = data.isMalicious ? 'none' : 'block';

      if (chipsContainer) {
        chipsContainer.innerHTML = '';
        data.chips.forEach(c => {
          const chip = document.createElement('span');
          chip.className = 'sim-chip ' + (c.trigger ? 'chip-trigger' : (c.clean ? 'chip-clean' : ''));
          chip.innerText = c.label;
          chipsContainer.appendChild(chip);
        });
      }

      if (titleEl) titleEl.innerText = data.title;
      if (descEl) descEl.innerText = data.desc;
    });
  });
}

/* =====================================================================
   9. HEX STREAM TICKER GENERATOR
   ===================================================================== */
function initHexStreamAnimation() {
  const container = document.getElementById('hud-hex-stream');
  if (!container) return;

  const hexLines = [
    '00000000: 25 50 44 46 2d 31 2e 37  0a 25 e2 e3 cf d3 0a 31  |%PDF-1.7.%.....1|',
    '00000010: 20 30 20 6f 62 6a 0a 3c  3c 2f 54 79 70 65 2f 43  | 0 obj.<</Type/C|',
    '00000020: 61 74 61 6c 6f 67 2f 50  61 67 65 73 20 32 20 30  |atalog/Pages 2 0|',
    '00000030: 20 52 2f <span class="hud-hex-highlight">4f 70 65 6e 41 63</span>  <span class="hud-hex-highlight">74 69 6f 6e</span> 20 33 20 30  | R/<span class="hud-hex-highlight">OpenAction</span> 3 0|',
    '00000040: 20 52 3e 3e 0a 65 6e 64  6f 62 6a 0a 32 20 30 20  | R>>.endobj.2 0 |',
    '00000050: 6f 62 6a 0a 3c 3c 2f 54  79 70 65 2f 50 61 67 65  |obj.<</Type/Page|',
    '00000060: 73 2f 4b 69 64 73 5b 34  20 30 20 52 5d 2f 43 6f  |s/Kids[4 0 R]/Co|',
    '00000070: 75 6e 74 20 31 3e 3e 0a  65 6e 64 6f 62 6a 0a 33  |unt 1>>.endobj.3|',
    '00000080: 20 30 20 6f 62 6a 0a 3c  3c 2f 53 2f <span class="hud-hex-danger">4a 61 76 61</span>  | 0 obj.<</S/<span class="hud-hex-danger">Java</span>|',
    '00000090: <span class="hud-hex-danger">53 63 72 69 70 74</span> 2f 4a  53 28 61 70 70 2e 61 6c  |<span class="hud-hex-danger">Script</span>/JS(app.al|',
    '000000a0: 65 72 74 28 31 29 29 3e  3e 0a 65 6e 64 6f 62 6a  |ert(1))>>.endobj|',
    '000000b0: 0a 78 72 65 66 0a 30 20  34 0a 30 30 30 30 30 30  |.xref.0 4.000000|',
    '000000c0: 30 30 30 30 20 36 35 35  33 35 20 66 20 0a 30 30  |0000 65535 f .00|',
    '000000d0: 30 30 30 30 30 30 31 35  20 30 30 30 30 30 20 6e  |00000015 00000 n|',
    '000000e0: 74 72 61 69 6c 65 72 0a  3c 3c 2f 53 69 7a 65 20  |trailer.<</Size |',
    '000000f0: 34 2f 52 6f 6f 74 20 31  20 30 20 52 3e 3e 0a 73  |4/Root 1 0 R>>.s|',
    '00000100: 74 61 72 74 78 72 65 66  0a 32 34 32 0a 25 25 45  |tartxref.242.%%E|',
    '00000110: 4f 46 0a                                           |OF.|'
  ];

  container.innerHTML = [...hexLines, ...hexLines].join('<br>');
}

