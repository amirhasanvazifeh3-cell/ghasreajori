/* ============================================================================
   قصر آجری | Brick Palace - اپلیکیشن کامل نمایشگاه و پنل مدیریت امن
   - بدون inline handlers (سازگار با Strict CSP روی Cloudflare Pages)
   - احراز هویت PBKDF2-SHA256 (120,000 دور) + قفل خودکار پس از ۵ تلاش ناموفق
   - ذخیره فایل‌های آپلودی بزرگ (عکس و PDF کاتالوگ) در IndexedDB + متادیتا در localStorage
   - پشتیبانی از فایل data/site-data.json برای انتشار همگانی روی Cloudflare Pages
   ============================================================================ */

(() => {
  'use strict';

  const STORAGE_KEY = 'ghasre_ajori_site_v2';
  const LOCK_KEY = 'ghasre_ajori_auth_lock_v1';
  const SESSION_KEY = 'ghasre_ajori_admin_session_v1';
  const QUOTE_RATE_KEY = 'ghasre_ajori_quote_last_ts';
  const IDB_NAME = 'GhasreAjoriMediaDB';
  const IDB_STORE = 'files';
  const SESSION_TTL_MS = 30 * 60 * 1000;
  const MAX_LOGIN_ATTEMPTS = 5;
  const LOCKOUT_MS = 15 * 60 * 1000;
  const MAX_IMG_BYTES = 5 * 1024 * 1024;
  const MAX_PDF_BYTES = 15 * 1024 * 1024;

  let state = null;
  let currentView = 'home';
  let activeCategoryFilter = 'all';
  let compareIds = [];
  let compareLightMode = 'day';
  let pickerCatFilter = 'all';
  let adminSessionTimer = null;
  let adminAuthenticated = false;
  let copyrightTaps = 0;
  let copyrightTapTimer = null;
  const mediaObjectUrls = new Map();

  /* -------------------- Security & Sanitization Helpers -------------------- */
  function esc(str) {
    return String(str ?? '').replace(/[&<>"']/g, ch => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;'
    }[ch]));
  }

  function safeUrl(url, fallback = '') {
    const raw = String(url || '').trim();
    if (!raw) return fallback;
    if (
      raw.startsWith('assets/') ||
      raw.startsWith('./assets/') ||
      raw.startsWith('data:image/') ||
      raw.startsWith('blob:') ||
      raw.startsWith('idb://')
    ) {
      return raw;
    }
    try {
      const parsed = new URL(raw, window.location.origin);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') return raw;
    } catch (_) {
      return fallback;
    }
    return fallback;
  }

  function safeHref(url) {
    const raw = String(url || '').trim();
    if (!raw) return '';
    try {
      const parsed = new URL(raw);
      if (['https:', 'http:', 'tel:', 'mailto:'].includes(parsed.protocol)) return raw;
    } catch (_) {
      return '';
    }
    return '';
  }

  function timingSafeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  }

  async function pbkdf2HashHex(password, salt, iterations = 120000) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error('Web Crypto API در این مرورگر در دسترس نیست. لطفاً از HTTPS یا مرورگر مدرن استفاده کنید.');
    }
    const enc = new TextEncoder();
    const keyMat = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: enc.encode(salt), iterations, hash: 'SHA-256' },
      keyMat,
      256
    );
    return Array.from(new Uint8Array(bits)).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  function randomHex(bytes = 16) {
    const arr = new Uint8Array(bytes);
    crypto.getRandomValues(arr);
    return Array.from(arr).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  /* -------------------- IndexedDB Media Storage (Large Photos & PDFs) -------------------- */
  function openMediaDB() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function saveBlobToIDB(key, blob) {
    const db = await openMediaDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(blob, key);
      tx.oncomplete = () => resolve(`idb://${key}`);
      tx.onerror = () => reject(tx.error);
    });
  }

  async function loadBlobFromIDB(key) {
    const db = await openMediaDB();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const req = tx.objectStore(IDB_STORE).get(key);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
  }

  async function resolveMediaUrl(url) {
    const cleaned = safeUrl(url);
    if (!cleaned.startsWith('idb://')) return cleaned;
    const key = cleaned.slice(6);
    if (mediaObjectUrls.has(key)) return mediaObjectUrls.get(key);
    try {
      const blob = await loadBlobFromIDB(key);
      if (!blob) return '';
      const objUrl = URL.createObjectURL(blob);
      mediaObjectUrls.set(key, objUrl);
      return objUrl;
    } catch (_) {
      return '';
    }
  }

  function fileToDataUrl(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => reject(reader.error);
      reader.readAsDataURL(file);
    });
  }

  /* -------------------- State Persistence & Hydration -------------------- */
  function cloneDefault() {
    return JSON.parse(JSON.stringify(window.DEFAULT_SITE_DATA));
  }

  async function loadInitialState() {
    let baseData = cloneDefault();
    // Try fetching published data/site-data.json (works on Cloudflare Pages / HTTP)
    try {
      const res = await fetch('data/site-data.json', { cache: 'no-store' });
      if (res.ok) {
        const remote = await res.json();
        if (remote && remote.categories && remote.products) {
          baseData = remote;
        }
      }
    } catch (_) {
      // Offline file:// fallback uses window.DEFAULT_SITE_DATA seamlessly
    }

    // Try Cloudflare D1 cloud API if bound
    try {
      const apiRes = await fetch('/api/site', { cache: 'no-store' });
      if (apiRes.ok) {
        const cloud = await apiRes.json();
        if (cloud && cloud.categories && cloud.products) {
          baseData = { ...baseData, ...cloud };
        }
      }
    } catch (_) {
      // Static mode
    }

    // Merge local admin edits if present
    try {
      const savedRaw = localStorage.getItem(STORAGE_KEY);
      if (savedRaw) {
        const local = JSON.parse(savedRaw);
        if (local && local.categories && local.products) {
          state = local;
          ensureStateIntegrity();
          return;
        }
      }
    } catch (_) {}

    state = baseData;
    ensureStateIntegrity();
  }

  function ensureStateIntegrity() {
    const def = cloneDefault();
    state.brand = { ...def.brand, ...(state.brand || {}) };
    state.contact = { ...def.contact, ...(state.contact || {}) };
    state.security = { ...def.security, ...(state.security || {}) };
    state.categories = Array.isArray(state.categories) && state.categories.length ? state.categories : def.categories;
    state.products = Array.isArray(state.products) ? state.products : def.products;
    state.catalogs = Array.isArray(state.catalogs) ? state.catalogs : def.catalogs;
    state.quotes = Array.isArray(state.quotes) ? state.quotes : [];
    state.auditLog = Array.isArray(state.auditLog) ? state.auditLog : [];
    // Default compare selection: 2 distinct bricks so comparison page is immediately impressive
    const activeProds = state.products.filter(p => p.active);
    if (!compareIds.length && activeProds.length >= 2) {
      const firstShamoti = activeProds.find(p => p.categoryId === 'shamoti') || activeProds[0];
      const firstEnglish = activeProds.find(p => p.categoryId === 'english') || activeProds[1];
      compareIds = [firstShamoti.id, firstEnglish.id];
    }
  }

  function saveState(auditAction = '') {
    if (auditAction) {
      state.auditLog.unshift({
        time: new Date().toLocaleString('fa-IR'),
        action: auditAction,
        actor: state.security.username
      });
      if (state.auditLog.length > 80) state.auditLog.length = 80;
    }
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch (e) {
      toast('ظرفیت حافظه مرورگر پر شد؛ لطفاً عکس‌ها را با حجم کمتر انتخاب کنید.', true);
    }
    // Optional cloud sync if D1 backend is active
    if (adminAuthenticated) {
      fetch('/api/site', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(state)
      }).catch(() => {});
    }
  }

  /* -------------------- UI Helpers -------------------- */
  let toastTimer = null;
  function toast(msg, isError = false) {
    const el = document.getElementById('toast');
    if (!el) return;
    el.textContent = msg;
    el.className = 'toast show' + (isError ? ' error' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.className = 'toast'; }, 3200);
  }

  function getCategory(catId) {
    return state.categories.find(c => c.id === catId) || null;
  }

  function getProductDisplayTitle(prod) {
    // Strictly category name (never show raw numeric code!)
    const cat = getCategory(prod.categoryId);
    return (prod.title && prod.title.trim()) ? prod.title.trim() : (cat ? cat.name : 'آجر نما');
  }

  function parseDimsInput(str) {
    return String(str || '')
      .split(/[،,]+/)
      .map(s => s.trim())
      .filter(Boolean);
  }

  async function hydrateImages(root = document) {
    const imgs = root.querySelectorAll('img[data-media-src]');
    for (const img of imgs) {
      const src = img.getAttribute('data-media-src');
      const resolved = await resolveMediaUrl(src);
      if (resolved) img.src = resolved;
    }
  }

  function openModal(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.add('open');
    el.setAttribute('aria-hidden', 'false');
    document.body.style.overflow = 'hidden';
  }

  function closeModal(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.remove('open');
    el.setAttribute('aria-hidden', 'true');
    if (!document.querySelector('.modal-overlay.open') && !document.getElementById('sideDrawer').classList.contains('open')) {
      document.body.style.overflow = '';
    }
  }

  /* -------------------- Drawer & Navigation -------------------- */
  function openDrawer() {
    document.getElementById('drawerBackdrop').classList.add('open');
    const drawer = document.getElementById('sideDrawer');
    drawer.classList.add('open');
    drawer.setAttribute('aria-hidden', 'false');
    document.getElementById('openDrawerBtn').setAttribute('aria-expanded', 'true');
    document.body.style.overflow = 'hidden';
  }

  function closeDrawer() {
    document.getElementById('drawerBackdrop').classList.remove('open');
    const drawer = document.getElementById('sideDrawer');
    drawer.classList.remove('open');
    drawer.setAttribute('aria-hidden', 'true');
    document.getElementById('openDrawerBtn').setAttribute('aria-expanded', 'false');
    if (!document.querySelector('.modal-overlay.open')) {
      document.body.style.overflow = '';
    }
  }

  function navigateTo(view, options = {}) {
    const validViews = ['home', 'search', 'compare', 'catalogs', 'contact'];
    if (!validViews.includes(view)) view = 'home';
    currentView = view;
    closeDrawer();

    document.querySelectorAll('.page-view').forEach(sec => {
      sec.classList.toggle('active', sec.id === `view-${view}`);
    });
    document.querySelectorAll('[data-nav]').forEach(btn => {
      if (btn.classList.contains('nav-item') || btn.classList.contains('drawer-link')) {
        btn.classList.toggle('active', btn.getAttribute('data-nav') === view);
      }
    });

    if (!options.skipHash && window.location.hash !== `#${view}`) {
      history.replaceState(null, '', `#${view}`);
    }

    if (view === 'search') {
      renderSearchView(options.query);
    } else if (view === 'compare') {
      renderCompareView();
    } else if (view === 'catalogs') {
      renderCatalogsView();
    } else if (view === 'contact') {
      renderContactView();
    } else {
      renderHomeProducts();
    }

    if (options.scrollTo) {
      setTimeout(() => {
        const target = document.getElementById(options.scrollTo);
        if (target) target.scrollIntoView({ behavior: 'smooth' });
      }, 60);
    } else {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  }

  /* -------------------- Render Brand, Contact, Footer -------------------- */
  async function renderBrandAndShell() {
    const b = state.brand;
    const c = state.contact;
    const logoResolved = await resolveMediaUrl(b.logo || 'assets/images/logo.png');

    ['headerLogo', 'drawerLogo', 'footerLogo', 'loginLogo', 'adminBarLogo'].forEach(id => {
      const img = document.getElementById(id);
      if (img && logoResolved) img.src = logoResolved;
    });

    document.getElementById('topBarText').textContent = b.topBarText;
    document.getElementById('headerBrandName').textContent = b.name;
    document.getElementById('headerBrandSub').textContent = b.showroomName || 'نمایشگاه تخصصی آجر نما · تبریز';
    document.getElementById('drawerBrandName').textContent = b.name;
    document.getElementById('footerBrandName').textContent = b.name;
    document.getElementById('footerAboutShort').textContent = b.aboutText;
    document.getElementById('footerAddress').textContent = c.address;
    document.getElementById('drawerAddress').textContent = c.address;
    document.getElementById('footerCopyright').textContent = b.footerNote;

    document.getElementById('heroEyebrow').textContent = b.heroEyebrow;
    document.getElementById('heroTitle').textContent = b.heroTitle;
    document.getElementById('heroSubtitle').textContent = b.heroSubtitle;
    document.getElementById('aboutTitle').textContent = b.aboutTitle;
    document.getElementById('aboutText').textContent = b.aboutText;

    const h1 = document.getElementById('heroImg1');
    const h2 = document.getElementById('heroImg2');
    const h3 = document.getElementById('heroImg3');
    h1.src = await resolveMediaUrl(b.heroImagePrimary) || 'assets/images/bricks/shamoti-02.jpg';
    h2.src = await resolveMediaUrl(b.heroImageSecondary) || 'assets/images/bricks/english-02.jpg';
    h3.src = await resolveMediaUrl(b.heroImageTertiary) || 'assets/images/bricks/black-01.jpg';

    const activeProds = state.products.filter(p => p.active);
    document.getElementById('metricCategories').textContent = `${state.categories.length.toLocaleString('fa-IR')} گروه`;
    document.getElementById('metricProducts').textContent = `${activeProds.length.toLocaleString('fa-IR')} نمونه`;

    const phonesHtml = c.phones.map(p =>
      `<a href="tel:${esc(p.raw)}" class="num">${esc(p.display)}</a>`
    ).join('');
    document.getElementById('topBarPhones').innerHTML = phonesHtml;
    document.getElementById('drawerPhones').innerHTML = phonesHtml;
    document.getElementById('footerPhones').innerHTML = phonesHtml;

    // Showcase cards
    const scGrid = document.getElementById('showcaseGrid');
    scGrid.innerHTML = (b.showcaseCards || []).map(card => `
      <article class="showcase-card">
        <div class="showcase-img">
          <img data-media-src="${esc(card.image)}" src="${esc(safeUrl(card.image))}" alt="${esc(card.title)}" loading="lazy">
        </div>
        <div class="showcase-body">
          <h3>${esc(card.title)}</h3>
          <p>${esc(card.subtitle)}</p>
        </div>
      </article>
    `).join('');
    hydrateImages(scGrid);

    renderContactBlocks();
    populateQuoteFormSelects();
    updateCompareBadges();
  }

  function renderContactBlocks() {
    const c = state.contact;
    const html = `
      <div class="contact-row">
        <small>نشانی نمایشگاه</small>
        <strong>${esc(c.address)}</strong>
        ${safeHref(c.mapUrl) ? `<a href="${esc(safeHref(c.mapUrl))}" target="_blank" rel="noopener noreferrer" class="btn btn-outline btn-sm" style="margin-top:10px;">مسیریابی روی نقشه</a>` : ''}
      </div>
      <div class="contact-row">
        <small>شماره‌های تماس مستقیم</small>
        <div class="phone-grid">
          ${c.phones.map(p => `
            <div class="phone-item">
              <div>
                <div style="font-size:0.75rem;color:var(--muted);">${esc(p.label)}</div>
                <a href="tel:${esc(p.raw)}" class="num">${esc(p.display)}</a>
              </div>
              <div style="display:flex;gap:6px;">
                <a href="tel:${esc(p.raw)}" class="btn btn-primary btn-sm">تماس</a>
                <button type="button" class="btn btn-outline btn-sm" data-copy-phone="${esc(p.raw)}">کپی</button>
              </div>
            </div>
          `).join('')}
        </div>
      </div>
      <div class="contact-row">
        <small>ساعات پاسخ‌گویی</small>
        <strong>${esc(c.workingHours)}</strong>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;">
          ${safeHref(c.whatsapp) ? `<a href="${esc(safeHref(c.whatsapp))}" target="_blank" rel="noopener noreferrer" class="btn btn-dark btn-sm">گفتگو در واتساپ</a>` : ''}
          ${safeHref(c.telegram) ? `<a href="${esc(safeHref(c.telegram))}" target="_blank" rel="noopener noreferrer" class="btn btn-outline btn-sm">تلگرام</a>` : ''}
          ${safeHref(c.instagram) ? `<a href="${esc(safeHref(c.instagram))}" target="_blank" rel="noopener noreferrer" class="btn btn-outline btn-sm">اینستاگرام</a>` : ''}
        </div>
      </div>
    `;
    const homeSum = document.getElementById('homeContactSummary');
    const pageDet = document.getElementById('contactPageDetails');
    if (homeSum) homeSum.innerHTML = html;
    if (pageDet) pageDet.innerHTML = html;
  }

  function populateQuoteFormSelects() {
    const pairs = [
      ['hqCategory', 'hqDim'],
      ['cqCategory', 'cqDim']
    ];
    for (const [catSelId, dimSelId] of pairs) {
      const catSel = document.getElementById(catSelId);
      const dimSel = document.getElementById(dimSelId);
      if (!catSel || !dimSel) continue;
      const prevCat = catSel.value;
      catSel.innerHTML = state.categories.map(c => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join('');
      if (prevCat && getCategory(prevCat)) catSel.value = prevCat;
      updateDimSelect(catSel, dimSel);
    }
  }

  function updateDimSelect(catSel, dimSel) {
    const cat = getCategory(catSel.value) || state.categories[0];
    const dims = cat ? (cat.dimensions || []) : [];
    dimSel.innerHTML = `<option value="نامشخص / مشاوره">نیاز به مشاوره ابعاد</option>` +
      dims.map(d => `<option value="${esc(d)}">${esc(d)} سانتی‌متر</option>`).join('');
  }

  /* -------------------- Category Directory & Home Products -------------------- */
  function renderCategoryDirectory() {
    const wrap = document.getElementById('categoryDirectory');
    wrap.innerHTML = state.categories.map(cat => {
      const count = state.products.filter(p => p.active && p.categoryId === cat.id).length;
      return `
        <button type="button" class="cat-card ${activeCategoryFilter === cat.id ? 'active' : ''}" data-select-cat="${esc(cat.id)}">
          <div class="cat-thumb">
            <img data-media-src="${esc(cat.coverImage)}" src="${esc(safeUrl(cat.coverImage))}" alt="${esc(cat.name)}" loading="lazy">
            <span class="cat-count">${count.toLocaleString('fa-IR')} نمونه</span>
          </div>
          <div class="cat-info">
            <h3>${esc(cat.name)}</h3>
            <p>${esc(cat.description)}</p>
            <div class="cat-range">${esc(cat.colorRange || 'مشاهده مشخصات و ابعاد')}</div>
          </div>
        </button>
      `;
    }).join('');
    hydrateImages(wrap);
  }

  function renderBrickCardsHtml(list) {
    if (!list.length) {
      return `<div style="grid-column:1/-1;text-align:center;padding:42px 20px;color:var(--muted);background:var(--bg);border:1px dashed var(--line-strong);border-radius:10px;">محصولی با این مشخصات پیدا نشد.</div>`;
    }
    return list.map(prod => {
      const displayTitle = getProductDisplayTitle(prod);
      const inCompare = compareIds.includes(prod.id);
      return `
        <article class="brick-card">
          <div class="brick-media" data-open-detail="${prod.id}">
            <img data-media-src="${esc(prod.image)}" src="${esc(safeUrl(prod.image))}" alt="${esc(displayTitle)}" loading="lazy">
            <div class="brick-overlay-actions">
              <button type="button" class="card-action-btn ${inCompare ? 'in-compare' : ''}" data-toggle-compare="${prod.id}">
                ${inCompare ? '✓ در مقایسه' : '+ مقایسه'}
              </button>
            </div>
          </div>
          <div class="brick-footer">
            <h3 class="brick-title" data-open-detail="${prod.id}">${esc(displayTitle)}</h3>
            <button type="button" class="brick-detail-link" data-open-detail="${prod.id}">مشخصات و ابعاد</button>
          </div>
        </article>
      `;
    }).join('');
  }

  function renderHomeProducts() {
    renderCategoryDirectory();

    const tabsWrap = document.getElementById('productFilterTabs');
    tabsWrap.innerHTML = `
      <button type="button" class="filter-tab ${activeCategoryFilter === 'all' ? 'active' : ''}" data-filter-cat="all">همه دسته‌بندی‌ها</button>
      ${state.categories.map(c => `
        <button type="button" class="filter-tab ${activeCategoryFilter === c.id ? 'active' : ''}" data-filter-cat="${esc(c.id)}">${esc(c.name)}</button>
      `).join('')}
    `;

    // Category spec banner
    const bannerWrap = document.getElementById('activeCategoryBanner');
    const selectedCat = activeCategoryFilter !== 'all' ? getCategory(activeCategoryFilter) : null;
    if (selectedCat) {
      bannerWrap.innerHTML = `
        <div class="cat-spec-banner">
          <h3>${esc(selectedCat.name)}</h3>
          <p>${esc(selectedCat.description)}</p>
          <div class="dims-wrap">
            <span class="dims-label">ابعاد قابل عرضه:</span>
            ${(selectedCat.dimensions || []).map(d => `<span class="dim-chip">${esc(d)}</span>`).join('')}
          </div>
        </div>
      `;
    } else {
      bannerWrap.innerHTML = '';
    }

    const q = (document.getElementById('homeProductSearch')?.value || '').trim().toLowerCase();
    const filtered = state.products.filter(p => {
      if (!p.active) return false;
      if (activeCategoryFilter !== 'all' && p.categoryId !== activeCategoryFilter) return false;
      if (!q) return true;
      const cat = getCategory(p.categoryId);
      const hay = [
        getProductDisplayTitle(p),
        p.description,
        p.dimensionsText,
        cat?.name,
        cat?.description,
        cat?.dimensionsText,
        cat?.colorRange
      ].join(' ').toLowerCase();
      return hay.includes(q);
    });

    document.getElementById('productsCountLabel').textContent =
      `نمایش ${filtered.length.toLocaleString('fa-IR')} نمونه واقعی · برای مشاهده مشخصات، ابعاد یا افزودن به مقایسه روی هر تصویر کلیک کنید.`;

    const grid = document.getElementById('homeProductsGrid');
    grid.innerHTML = renderBrickCardsHtml(filtered);
    hydrateImages(grid);
  }

  /* -------------------- Product Detail Modal -------------------- */
  async function openProductDetail(prodId) {
    const prod = state.products.find(p => p.id === Number(prodId));
    if (!prod) return;
    const cat = getCategory(prod.categoryId);
    const title = getProductDisplayTitle(prod);
    const desc = prod.description || cat?.description || '';
    const dims = (prod.dimensions && prod.dimensions.length) ? prod.dimensions : (cat?.dimensions || []);
    const imgUrl = await resolveMediaUrl(prod.image);
    const inCompare = compareIds.includes(prod.id);

    document.getElementById('detailModalTitle').textContent = title;
    document.getElementById('detailModalBody').innerHTML = `
      <div class="detail-image-box">
        <img src="${esc(imgUrl)}" alt="${esc(title)}">
      </div>
      <div style="margin-bottom:18px;">
        <h4 style="margin:0 0 8px;color:var(--teal-deep);font-size:1rem;">توضیحات تخصصی</h4>
        <p style="margin:0;color:var(--ink-soft);font-size:0.93rem;">${esc(desc)}</p>
      </div>
      <div style="margin-bottom:22px;">
        <h4 style="margin:0 0 10px;color:var(--teal-deep);font-size:1rem;">ابعاد قابل عرضه (سانتی‌متر)</h4>
        <div class="dims-wrap">
          ${dims.map(d => `<span class="dim-chip">${esc(d)}</span>`).join('')}
        </div>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;padding-top:16px;border-top:1px solid var(--line);">
        <button type="button" class="btn btn-primary" data-quote-cat="${esc(prod.categoryId)}">استعلام قیمت این محصول</button>
        <button type="button" class="btn btn-dark" data-modal-compare="${prod.id}">
          ${inCompare ? 'حذف از گالری مقایسه' : 'افزودن به گالری مقایسه'}
        </button>
        <button type="button" class="btn btn-outline" data-nav="compare" data-close-modal="productDetailModal">مشاهده گالری مقایسه</button>
      </div>
    `;
    openModal('productDetailModal');
  }

  /* -------------------- Dedicated Search View -------------------- */
  function renderSearchView(prefillQuery) {
    const input = document.getElementById('pageSearchInput');
    if (typeof prefillQuery === 'string') {
      input.value = prefillQuery;
    }
    const q = input.value.trim().toLowerCase();
    const list = state.products.filter(p => {
      if (!p.active) return false;
      if (!q) return true;
      const cat = getCategory(p.categoryId);
      const hay = [
        getProductDisplayTitle(p),
        p.description,
        p.dimensionsText,
        cat?.name,
        cat?.description,
        cat?.dimensionsText,
        cat?.colorRange
      ].join(' ').toLowerCase();
      return hay.includes(q);
    });

    document.getElementById('searchResultsTitle').textContent = q ? `نتایج جستجو برای «${input.value.trim()}»` : 'تمامی محصولات نمایشگاه';
    document.getElementById('searchResultsCount').textContent = `${list.length.toLocaleString('fa-IR')} مورد یافت شد`;

    const grid = document.getElementById('searchResultsGrid');
    grid.innerHTML = renderBrickCardsHtml(list);
    hydrateImages(grid);
  }

  /* -------------------- Brick Comparison Gallery View -------------------- */
  function updateCompareBadges() {
    const count = compareIds.length;
    ['headerCompareCount', 'drawerCompareCount'].forEach(id => {
      const el = document.getElementById(id);
      if (el) {
        el.textContent = count.toLocaleString('fa-IR');
        el.setAttribute('data-count', String(count));
      }
    });
  }

  function toggleCompareItem(prodId) {
    const id = Number(prodId);
    if (compareIds.includes(id)) {
      compareIds = compareIds.filter(x => x !== id);
      toast('از لیست مقایسه حذف شد.');
    } else {
      if (compareIds.length >= 3) {
        toast('حداکثر ۳ نمونه آجر را می‌توان همزمان مقایسه کرد.', true);
        return;
      }
      compareIds.push(id);
      toast('به گالری مقایسه اضافه شد.');
    }
    updateCompareBadges();
    if (currentView === 'home') renderHomeProducts();
    if (currentView === 'search') renderSearchView();
    if (currentView === 'compare') renderCompareView();
  }

  async function renderCompareView() {
    const slotsGrid = document.getElementById('compareSlotsGrid');
    const selected = compareIds
      .map(id => state.products.find(p => p.id === id && p.active))
      .filter(Boolean);

    const lightClass = `light-${compareLightMode}`;
    let html = '';
    for (let i = 0; i < 3; i++) {
      const prod = selected[i];
      if (!prod) {
        html += `
          <div class="compare-slot empty">
            <p style="margin:0 0 14px;font-weight:700;color:var(--teal-deep);">جایگاه ${ (i + 1).toLocaleString('fa-IR') } خالی است</p>
            <p style="margin:0 0 18px;font-size:0.84rem;">یک نمونه آجر دیگر انتخاب کنید تا بافت و مشخصات آن را در کنار سایر مدل‌ها مقایسه کنید.</p>
            <button type="button" class="btn btn-outline btn-sm" data-open-picker="1">انتخاب آجر +</button>
          </div>
        `;
      } else {
        const cat = getCategory(prod.categoryId);
        const title = getProductDisplayTitle(prod);
        const desc = prod.description || cat?.description || '';
        const dims = (prod.dimensions && prod.dimensions.length) ? prod.dimensions : (cat?.dimensions || []);
        html += `
          <article class="compare-slot">
            <div class="compare-img-wrap ${lightClass}">
              <img data-media-src="${esc(prod.image)}" src="${esc(safeUrl(prod.image))}" alt="${esc(title)}">
            </div>
            <div class="compare-slot-body">
              <div class="compare-slot-head">
                <h3>${esc(title)}</h3>
                <button type="button" class="btn btn-danger btn-sm" data-remove-compare="${prod.id}">حذف</button>
              </div>
              <div class="compare-meta-row">
                <strong>طیف و ویژگی اصلی</strong>
                <span>${esc(cat?.colorRange || 'آجر نسوز استاندارد')}</span>
              </div>
              <div class="compare-meta-row">
                <strong>توضیحات فنی</strong>
                <span>${esc(desc)}</span>
              </div>
              <div class="compare-meta-row">
                <strong>ابعاد قابل عرضه</strong>
                <div class="dims-wrap" style="margin-top:6px;">
                  ${dims.map(d => `<span class="dim-chip">${esc(d)}</span>`).join('')}
                </div>
              </div>
              <div style="margin-top:auto;padding-top:12px;">
                <button type="button" class="btn btn-primary btn-sm" style="width:100%;" data-quote-cat="${esc(prod.categoryId)}">استعلام قیمت این دسته</button>
              </div>
            </div>
          </article>
        `;
      }
    }
    slotsGrid.innerHTML = html;
    hydrateImages(slotsGrid);

    // Split slider if >= 2 items selected
    const splitBox = document.getElementById('splitCompareBox');
    if (selected.length >= 2) {
      splitBox.style.display = 'block';
      document.getElementById('splitImgA').src = await resolveMediaUrl(selected[0].image);
      document.getElementById('splitImgB').src = await resolveMediaUrl(selected[1].image);
      updateSplitSlider(document.getElementById('splitRange').value);
    } else {
      splitBox.style.display = 'none';
    }
  }

  function updateSplitSlider(val) {
    const pct = Math.max(0, Math.min(100, Number(val)));
    document.getElementById('splitTopLayer').style.clipPath = `inset(0 ${100 - pct}% 0 0)`;
    document.getElementById('splitDivider').style.left = `${pct}%`;
  }

  function openComparePicker() {
    renderComparePickerGrid();
    openModal('comparePickerModal');
  }

  function renderComparePickerGrid() {
    const tabs = document.getElementById('pickerCatTabs');
    tabs.innerHTML = `
      <button type="button" class="filter-tab ${pickerCatFilter === 'all' ? 'active' : ''}" data-picker-cat="all">همه</button>
      ${state.categories.map(c => `
        <button type="button" class="filter-tab ${pickerCatFilter === c.id ? 'active' : ''}" data-picker-cat="${esc(c.id)}">${esc(c.shortName || c.name)}</button>
      `).join('')}
    `;
    const list = state.products.filter(p => p.active && (pickerCatFilter === 'all' || p.categoryId === pickerCatFilter));
    const grid = document.getElementById('pickerGrid');
    grid.innerHTML = list.map(p => {
      const selected = compareIds.includes(p.id);
      return `
        <button type="button" class="picker-item" data-pick-brick="${p.id}" style="${selected ? 'border-color:var(--brick);box-shadow:0 0 0 2px rgba(176,67,37,0.2);' : ''}">
          <img data-media-src="${esc(p.image)}" src="${esc(safeUrl(p.image))}" alt="${esc(getProductDisplayTitle(p))}">
          <span>${esc(getProductDisplayTitle(p))} ${selected ? '✓' : ''}</span>
        </button>
      `;
    }).join('');
    hydrateImages(grid);
  }

  /* -------------------- Catalog Downloads View -------------------- */
  function renderCatalogsView() {
    const grid = document.getElementById('catalogsGrid');
    if (!state.catalogs.length) {
      grid.innerHTML = `<div class="admin-card" style="grid-column:1/-1;text-align:center;color:var(--muted);">هنوز کاتالوگی ثبت نشده است.</div>`;
      return;
    }
    grid.innerHTML = state.catalogs.map(catlg => `
      <article class="catalog-card">
        <div class="catalog-top">
          <div>
            <span class="catalog-badge">${esc(catlg.categoryLabel || 'کاتالوگ رسمی')}</span>
            <h3>${esc(catlg.title)}</h3>
          </div>
        </div>
        <p>${esc(catlg.description)}</p>
        <div class="catalog-foot">
          <span class="catalog-meta">${esc(catlg.fileSize || 'PDF')} · بروزرسانی ${esc(catlg.updatedAt || '')}</span>
          <button type="button" class="btn btn-primary btn-sm" data-download-catalog="${esc(catlg.id)}">
            دانلود کاتالوگ
          </button>
        </div>
      </article>
    `).join('');
  }

  async function downloadCatalog(catlgId) {
    const item = state.catalogs.find(c => c.id === catlgId);
    if (!item) return;

    // 1. If admin uploaded a real PDF/Image (stored in IndexedDB or URL)
    if (item.fileUrl) {
      const resolved = await resolveMediaUrl(item.fileUrl);
      if (resolved) {
        const a = document.createElement('a');
        a.href = resolved;
        a.download = item.fileName || 'ghasre-ajori-catalog.pdf';
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        document.body.appendChild(a);
        a.click();
        a.remove();
        toast('دانلود کاتالوگ آغاز شد.');
        return;
      }
    }

    // 2. Otherwise generate a clean printable architectural specification catalog sheet on-the-fly
    const cats = item.categoryId === 'all'
      ? state.categories
      : state.categories.filter(c => c.id === item.categoryId || (item.id === 'cat-white-black' && (c.id === 'white' || c.id === 'black')));

    const printWin = window.open('', '_blank', 'width=960,height=780');
    if (!printWin) {
      toast('لطفاً باز شدن پنجره (Pop-up) را برای ذخیره PDF مجاز کنید.', true);
      return;
    }

    const logoSrc = await resolveMediaUrl(state.brand.logo);
    const catSections = await Promise.all(cats.map(async cat => {
      const prods = state.products.filter(p => p.active && p.categoryId === cat.id);
      const imgs = await Promise.all(prods.map(async p => {
        const u = await resolveMediaUrl(p.image);
        return `<div class="pbox"><img src="${esc(u)}" alt="${esc(cat.name)}"><div>${esc(cat.name)}</div></div>`;
      }));
      return `
        <section class="csec">
          <h2>${esc(cat.name)}</h2>
          <p>${esc(cat.description)}</p>
          <div class="dims"><strong>ابعاد قابل عرضه:</strong> ${esc(cat.dimensionsText || (cat.dimensions || []).join('، '))}</div>
          <div class="pgrid">${imgs.join('')}</div>
        </section>
      `;
    }));

    printWin.document.write(`<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
      <title>${esc(item.title)}</title>
      <style>
        body{font-family:Tahoma,Arial,sans-serif;color:#152b30;margin:0;padding:28px;line-height:1.8;background:#fff}
        .head{display:flex;align-items:center;justify-content:space-between;border-bottom:3px solid #b04325;padding-bottom:16px;margin-bottom:24px}
        .head img{width:64px;height:64px}
        .csec{margin-bottom:28px;page-break-inside:avoid}
        .csec h2{color:#173f47;margin:0 0 6px;border-right:4px solid #57bcc8;padding-right:10px}
        .dims{background:#ebf6f8;padding:10px 14px;border-radius:6px;margin:10px 0 14px;font-size:13px}
        .pgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
        .pbox{border:1px solid #ddd;border-radius:6px;overflow:hidden;text-align:center}
        .pbox img{width:100%;height:130px;object-fit:cover;display:block}
        .pbox div{padding:6px;font-size:12px;font-weight:bold;color:#173f47}
        .foot{margin-top:30px;padding-top:14px;border-top:1px solid #ccc;font-size:13px;color:#3c5359}
        @media print{.noprint{display:none}}
      </style></head><body>
      <div class="head">
        <div style="display:flex;align-items:center;gap:12px;">
          <img src="${esc(logoSrc)}" alt="">
          <div>
            <h1 style="margin:0;font-size:20px;color:#173f47;">${esc(item.title)}</h1>
            <div style="font-size:12px;color:#666;">${esc(state.brand.name)} · ${esc(state.brand.showroomName)}</div>
          </div>
        </div>
        <button class="noprint" onclick="window.print()" style="padding:10px 18px;background:#b04325;color:#fff;border:0;border-radius:6px;cursor:pointer;font-weight:bold;">ذخیره PDF / چاپ کاتالوگ</button>
      </div>
      ${catSections.join('')}
      <div class="foot">
        <strong>نشانی نمایشگاه:</strong> ${esc(state.contact.address)}<br>
        <strong>شماره‌های تماس:</strong> ${state.contact.phones.map(p => esc(p.display)).join('  |  ')}
      </div>
    </body></html>`);
    printWin.document.close();
  }

  /* -------------------- Contact View & Quote Submission -------------------- */
  function renderContactView() {
    renderContactBlocks();
    populateQuoteFormSelects();
  }

  function handleQuoteSubmit(form) {
    const fd = new FormData(form);
    // Honeypot anti-spam trap
    if (String(fd.get('website_hp') || '').trim() !== '') {
      form.reset();
      return;
    }
    // Rate limit (1 submission per 20 seconds)
    const lastTs = Number(localStorage.getItem(QUOTE_RATE_KEY) || 0);
    if (Date.now() - lastTs < 20000) {
      toast('درخواست قبلی شما ثبت شده است؛ لطفاً چند لحظه صبر کنید.', true);
      return;
    }

    const name = String(fd.get('name') || '').trim();
    const phone = String(fd.get('phone') || '').trim();
    if (name.length < 2) {
      toast('لطفاً نام و نام خانوادگی معتبر وارد کنید.', true);
      return;
    }
    const digitsOnly = phone.replace(/[^\d۰-۹]/g, '');
    if (digitsOnly.length < 8) {
      toast('لطفاً شماره تماس معتبر وارد کنید.', true);
      return;
    }

    const cat = getCategory(fd.get('category'));
    const entry = {
      id: Date.now(),
      name,
      phone,
      category: cat ? cat.name : String(fd.get('category') || ''),
      dimension: String(fd.get('dimension') || ''),
      area: String(fd.get('area') || '').trim(),
      city: String(fd.get('city') || '').trim(),
      note: String(fd.get('note') || '').trim(),
      status: 'جدید',
      date: new Date().toLocaleString('fa-IR')
    };

    state.quotes.unshift(entry);
    localStorage.setItem(QUOTE_RATE_KEY, String(Date.now()));
    saveState();

    // Also attempt cloud API submission if D1 is configured
    fetch('/api/quotes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(entry)
    }).catch(() => {});

    form.reset();
    populateQuoteFormSelects();
    toast('درخواست استعلام شما با موفقیت ثبت شد. کارشناسان قصر آجری با شما تماس می‌گیرند.');
  }

  /* ==================== HIDDEN SECURE ADMIN PORTAL ==================== */
  function getLockState() {
    try {
      return JSON.parse(localStorage.getItem(LOCK_KEY) || '{"attempts":0,"lockedUntil":0}');
    } catch (_) {
      return { attempts: 0, lockedUntil: 0 };
    }
  }

  function setLockState(obj) {
    localStorage.setItem(LOCK_KEY, JSON.stringify(obj));
  }

  function checkSessionValid() {
    try {
      const raw = sessionStorage.getItem(SESSION_KEY);
      if (!raw) return false;
      const sess = JSON.parse(raw);
      return Boolean(sess && sess.token && sess.exp > Date.now());
    } catch (_) {
      return false;
    }
  }

  function refreshSessionActivity() {
    if (!adminAuthenticated) return;
    try {
      const sess = JSON.parse(sessionStorage.getItem(SESSION_KEY) || '{}');
      if (sess.token) {
        sess.exp = Date.now() + SESSION_TTL_MS;
        sessionStorage.setItem(SESSION_KEY, JSON.stringify(sess));
      }
    } catch (_) {}
    clearTimeout(adminSessionTimer);
    adminSessionTimer = setTimeout(() => {
      if (adminAuthenticated) {
        logoutAdmin('به دلیل عدم فعالیت، نشست مدیریت جهت امنیت بسته شد.');
      }
    }, SESSION_TTL_MS);
  }

  function openAdminPortal() {
    closeDrawer();
    document.getElementById('publicApp').style.display = 'none';
    const adminApp = document.getElementById('adminApp');
    adminApp.classList.add('open');
    adminApp.setAttribute('aria-hidden', 'false');

    if (checkSessionValid()) {
      adminAuthenticated = true;
      showAdminWorkspace();
    } else {
      adminAuthenticated = false;
      document.getElementById('adminLoginScreen').style.display = 'block';
      document.getElementById('adminWorkspace').style.display = 'none';
      updateLockoutUI();
    }
    window.scrollTo(0, 0);
  }

  function closeAdminPortal() {
    document.getElementById('adminApp').classList.remove('open');
    document.getElementById('adminApp').setAttribute('aria-hidden', 'true');
    document.getElementById('publicApp').style.display = 'block';
    history.replaceState(null, '', `#${currentView}`);
    renderBrandAndShell();
    renderHomeProducts();
  }

  function logoutAdmin(msg = 'با موفقیت از پنل مدیریت خارج شدید.') {
    adminAuthenticated = false;
    sessionStorage.removeItem(SESSION_KEY);
    clearTimeout(adminSessionTimer);
    fetch('/api/auth', { method: 'DELETE' }).catch(() => {});
    document.getElementById('adminWorkspace').style.display = 'none';
    document.getElementById('adminLoginScreen').style.display = 'block';
    closeAdminPortal();
    toast(msg);
  }

  function updateLockoutUI() {
    const lock = getLockState();
    const banner = document.getElementById('lockoutBanner');
    if (lock.lockedUntil > Date.now()) {
      const mins = Math.ceil((lock.lockedUntil - Date.now()) / 60000);
      banner.style.display = 'block';
      banner.textContent = `به دلیل ۵ تلاش ناموفق پیاپی، ورود به پنل تا ${mins.toLocaleString('fa-IR')} دقیقه دیگر قفل شده است.`;
    } else {
      banner.style.display = 'none';
    }
  }

  async function handleAdminLogin(e) {
    e.preventDefault();
    const lock = getLockState();
    if (lock.lockedUntil > Date.now()) {
      updateLockoutUI();
      toast('پنل موقتاً قفل است.', true);
      return;
    }

    const user = document.getElementById('loginUser').value.trim();
    const pass = document.getElementById('loginPass').value;

    // Try cloud D1 auth first if deployed with D1
    let cloudAccepted = false;
    try {
      const res = await fetch('/api/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: user, password: pass })
      });
      if (res.ok) {
        cloudAccepted = true;
      } else if (res.status === 401 || res.status === 429) {
        const d = await res.json().catch(() => ({}));
        toast(d.error || 'نام کاربری یا رمز عبور نادرست است.', true);
        return;
      }
    } catch (_) {
      // Fall back to client-side PBKDF2-SHA256 verification
    }

    let ok = cloudAccepted;
    if (!ok) {
      try {
        const sec = state.security;
        const hash = await pbkdf2HashHex(pass, sec.salt, sec.iterations || 120000);
        ok = timingSafeEqual(user, sec.username) && timingSafeEqual(hash, sec.passwordHash);
      } catch (err) {
        toast(err.message, true);
        return;
      }
    }

    if (ok) {
      setLockState({ attempts: 0, lockedUntil: 0 });
      sessionStorage.setItem(SESSION_KEY, JSON.stringify({
        token: randomHex(24),
        user,
        exp: Date.now() + SESSION_TTL_MS
      }));
      adminAuthenticated = true;
      document.getElementById('adminLoginForm').reset();
      saveState('ورود موفق به پنل مدیریت');
      showAdminWorkspace();
      toast('خوش آمدید؛ نشست امن مدیریت فعال شد.');
    } else {
      const attempts = (lock.attempts || 0) + 1;
      const lockedUntil = attempts >= MAX_LOGIN_ATTEMPTS ? Date.now() + LOCKOUT_MS : 0;
      setLockState({ attempts, lockedUntil });
      saveState(`تلاش ناموفق ورود (${user || 'خالی'})`);
      updateLockoutUI();
      toast(
        lockedUntil
          ? '۵ تلاش ناموفق! پنل به مدت ۱۵ دقیقه قفل شد.'
          : `نام کاربری یا رمز عبور نادرست است (${MAX_LOGIN_ATTEMPTS - attempts} تلاش باقی‌مانده).`,
        true
      );
    }
  }

  function showAdminWorkspace() {
    document.getElementById('adminLoginScreen').style.display = 'none';
    document.getElementById('adminWorkspace').style.display = 'block';
    document.getElementById('adminSessionInfo').textContent = `کاربر: ${state.security.username} · نشست امن با خروج خودکار`;
    refreshSessionActivity();
    renderAllAdminTabs();
  }

  function switchAdminTab(tabName) {
    document.querySelectorAll('.admin-tab-btn').forEach(b => {
      b.classList.toggle('active', b.getAttribute('data-admin-tab') === tabName);
    });
    document.querySelectorAll('.admin-panel').forEach(p => {
      p.classList.toggle('active', p.id === `admin-tab-${tabName}`);
    });
    renderAllAdminTabs();
  }

  function renderAllAdminTabs() {
    if (!adminAuthenticated) return;
    // Dashboard stats
    const activeProds = state.products.filter(p => p.active).length;
    const newQuotes = state.quotes.filter(q => q.status === 'جدید').length;
    document.getElementById('stProducts').textContent = activeProds.toLocaleString('fa-IR');
    document.getElementById('stCategories').textContent = state.categories.length.toLocaleString('fa-IR');
    document.getElementById('stCatalogs').textContent = state.catalogs.length.toLocaleString('fa-IR');
    document.getElementById('stNewQuotes').textContent = newQuotes.toLocaleString('fa-IR');

    const qBadge = document.getElementById('adminNewQuotesBadge');
    qBadge.textContent = newQuotes.toLocaleString('fa-IR');
    qBadge.setAttribute('data-count', String(newQuotes));

    document.getElementById('dashRecentQuotes').innerHTML = state.quotes.length
      ? state.quotes.slice(0, 5).map(q => `
          <div style="padding:10px 0;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;">
            <span><strong>${esc(q.name)}</strong> (${esc(q.phone)}) — ${esc(q.category)} ${q.dimension ? `· ${esc(q.dimension)}` : ''}</span>
            <span class="status-badge status-active">${esc(q.status)}</span>
          </div>
        `).join('')
      : '<p class="section-sub">هنوز درخواستی ثبت نشده است.</p>';

    document.getElementById('dashAuditList').innerHTML = state.auditLog.length
      ? state.auditLog.slice(0, 6).map(a => `
          <div style="padding:7px 0;border-bottom:1px solid var(--line);font-size:0.83rem;display:flex;justify-content:space-between;">
            <span>${esc(a.action)}</span>
            <span style="color:var(--muted);">${esc(a.time)}</span>
          </div>
        `).join('')
      : '<p class="section-sub">رویدادی ثبت نشده است.</p>';

    // Products filter dropdown & table
    const pf = document.getElementById('adminProdCatFilter');
    const prevFilter = pf.value || 'all';
    pf.innerHTML = `<option value="all">همه دسته‌بندی‌ها</option>` +
      state.categories.map(c => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join('');
    pf.value = prevFilter;

    const prodsFiltered = state.products.filter(p => pf.value === 'all' || p.categoryId === pf.value);
    const ptBody = document.getElementById('adminProductsTable');
    ptBody.innerHTML = prodsFiltered.map(p => `
      <tr>
        <td><img class="thumb-sm" data-media-src="${esc(p.image)}" src="${esc(safeUrl(p.image))}" alt=""></td>
        <td><strong>${esc(getProductDisplayTitle(p))}</strong></td>
        <td><span class="status-badge ${p.active ? 'status-active' : 'status-inactive'}">${p.active ? 'فعال' : 'غیرفعال'}</span></td>
        <td>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <button type="button" class="btn btn-outline btn-sm" data-admin-edit-prod="${p.id}">ویرایش</button>
            <button type="button" class="btn btn-danger btn-sm" data-admin-del-prod="${p.id}">حذف</button>
          </div>
        </td>
      </tr>
    `).join('') || '<tr><td colspan="4">محصولی وجود ندارد.</td></tr>';
    hydrateImages(ptBody);

    // Categories table
    const ctBody = document.getElementById('adminCategoriesTable');
    ctBody.innerHTML = state.categories.map(c => `
      <tr>
        <td><img class="thumb-sm" data-media-src="${esc(c.coverImage)}" src="${esc(safeUrl(c.coverImage))}" alt=""></td>
        <td><strong>${esc(c.name)}</strong></td>
        <td>${esc(c.colorRange || '-')}</td>
        <td style="max-width:260px;font-size:0.78rem;">${esc(c.dimensionsText || (c.dimensions || []).join('، '))}</td>
        <td>
          <div style="display:flex;gap:6px;">
            <button type="button" class="btn btn-outline btn-sm" data-admin-edit-cat="${esc(c.id)}">ویرایش</button>
            <button type="button" class="btn btn-danger btn-sm" data-admin-del-cat="${esc(c.id)}">حذف</button>
          </div>
        </td>
      </tr>
    `).join('');
    hydrateImages(ctBody);

    // Catalogs table
    document.getElementById('adminCatalogsTable').innerHTML = state.catalogs.map(cg => `
      <tr>
        <td><strong>${esc(cg.title)}</strong></td>
        <td>${esc(cg.categoryLabel || 'همه')}</td>
        <td>${cg.fileUrl ? 'فایل آپلودشده' : 'نسخه چاپی خودکار'} (${esc(cg.fileSize || '')})</td>
        <td>
          <div style="display:flex;gap:6px;">
            <button type="button" class="btn btn-outline btn-sm" data-admin-edit-catlg="${esc(cg.id)}">ویرایش</button>
            <button type="button" class="btn btn-danger btn-sm" data-admin-del-catlg="${esc(cg.id)}">حذف</button>
          </div>
        </td>
      </tr>
    `).join('') || '<tr><td colspan="4">کاتالوگی ثبت نشده است.</td></tr>';

    // Appearance form values
    const b = state.brand;
    document.getElementById('apBrandName').value = b.name || '';
    document.getElementById('apShowroomName').value = b.showroomName || '';
    document.getElementById('apTopBar').value = b.topBarText || '';
    document.getElementById('apHeroEyebrow').value = b.heroEyebrow || '';
    document.getElementById('apHeroTitle').value = b.heroTitle || '';
    document.getElementById('apHeroSubtitle').value = b.heroSubtitle || '';
    document.getElementById('apHeroImg1').value = b.heroImagePrimary || '';
    document.getElementById('apHeroImg2').value = b.heroImageSecondary || '';
    document.getElementById('apHeroImg3').value = b.heroImageTertiary || '';
    document.getElementById('apAboutTitle').value = b.aboutTitle || '';
    document.getElementById('apAboutText').value = b.aboutText || '';
    document.getElementById('apFooterNote').value = b.footerNote || '';

    // Showcase cards editor
    document.getElementById('showcaseEditList').innerHTML = (b.showcaseCards || []).map((sc, idx) => `
      <div style="padding:14px;border:1px solid var(--line);border-radius:8px;margin-bottom:12px;background:var(--bg);">
        <div class="form-grid">
          <div class="field-group">
            <label>عنوان کارت ${(idx + 1).toLocaleString('fa-IR')}</label>
            <input class="sc-title" data-idx="${idx}" value="${esc(sc.title)}">
          </div>
          <div class="field-group">
            <label>مسیر تصویر (یا آپلود پایین)</label>
            <input class="sc-img" data-idx="${idx}" dir="ltr" value="${esc(sc.image)}">
          </div>
        </div>
        <div class="field-group" style="margin-bottom:8px;">
          <label>توضیح کوتاه</label>
          <input class="sc-sub" data-idx="${idx}" value="${esc(sc.subtitle)}">
        </div>
        <input type="file" class="sc-file" data-idx="${idx}" accept="image/*">
      </div>
    `).join('');

    // Contact form values
    const c = state.contact;
    document.getElementById('ctAddress').value = c.address || '';
    document.getElementById('ctHours').value = c.workingHours || '';
    document.getElementById('ctMapUrl').value = c.mapUrl || '';
    document.getElementById('ctWhatsapp').value = c.whatsapp || '';
    document.getElementById('ctInstagram').value = c.instagram || '';
    document.getElementById('ctTelegram').value = c.telegram || '';
    renderAdminPhoneRows();

    // Quotes table
    document.getElementById('adminQuotesTable').innerHTML = state.quotes.map(q => `
      <tr>
        <td><strong>${esc(q.name)}</strong><br><small style="color:var(--muted);">${esc(q.city || '-')} · ${esc(q.date || '')}</small></td>
        <td><a href="tel:${esc(q.phone)}" class="num" style="color:var(--brick);font-weight:700;">${esc(q.phone)}</a></td>
        <td>${esc(q.category)}<br><small>${esc(q.dimension || '-')}</small></td>
        <td style="max-width:220px;">${esc(q.area || '-')}<br><small style="color:var(--muted);">${esc(q.note || '')}</small></td>
        <td>
          <select data-quote-status="${q.id}" style="padding:6px;border:1px solid var(--line-strong);border-radius:6px;">
            ${['جدید', 'در حال پیگیری', 'پاسخ داده شد', 'بسته شد'].map(st => `<option ${q.status === st ? 'selected' : ''}>${st}</option>`).join('')}
          </select>
        </td>
        <td><button type="button" class="btn btn-danger btn-sm" data-del-quote="${q.id}">حذف</button></td>
      </tr>
    `).join('') || '<tr><td colspan="6">هنوز درخواست استعلامی ثبت نشده است.</td></tr>';

    // Security form & audit log
    document.getElementById('secNewUser').value = state.security.username || '';
    document.getElementById('secSecretRoute').value = state.security.secretRoute || 'ghasre-panel-94';
    document.getElementById('fullAuditTable').innerHTML = state.auditLog.map(a => `
      <tr><td>${esc(a.time)}</td><td>${esc(a.action)}</td><td>${esc(a.actor)}</td></tr>
    `).join('') || '<tr><td colspan="3">هنوز گزارشی ثبت نشده است.</td></tr>';
  }

  function renderAdminPhoneRows() {
    const wrap = document.getElementById('adminPhonesList');
    wrap.innerHTML = (state.contact.phones || []).map((p, idx) => `
      <div class="form-grid" style="grid-template-columns:1fr 1fr 1fr auto;align-items:end;margin-bottom:10px;">
        <div class="field-group" style="margin:0;">
          <label>عنوان خط</label>
          <input class="ph-label" data-idx="${idx}" value="${esc(p.label)}">
        </div>
        <div class="field-group" style="margin:0;">
          <label>نمایش فارسی</label>
          <input class="ph-display" data-idx="${idx}" value="${esc(p.display)}">
        </div>
        <div class="field-group" style="margin:0;">
          <label>شماره انگلیسی (برای تماس)</label>
          <input class="ph-raw" data-idx="${idx}" dir="ltr" value="${esc(p.raw)}">
        </div>
        <button type="button" class="btn btn-danger btn-sm" data-remove-phone="${idx}">حذف</button>
      </div>
    `).join('');
  }

  /* -------------------- Admin CRUD Handlers -------------------- */
  function openAdminProductModal(prodId = null) {
    const catSel = document.getElementById('editProdCat');
    catSel.innerHTML = state.categories.map(c => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join('');
    document.getElementById('editProdFile').value = '';

    if (prodId) {
      const p = state.products.find(x => x.id === Number(prodId));
      if (!p) return;
      document.getElementById('apModalTitle').textContent = 'ویرایش محصول';
      document.getElementById('editProdId').value = p.id;
      catSel.value = p.categoryId;
      document.getElementById('editProdTitle').value = getProductDisplayTitle(p);
      document.getElementById('editProdDesc').value = p.description || '';
      document.getElementById('editProdDims').value = p.dimensionsText || (p.dimensions || []).join('، ');
      document.getElementById('editProdImgUrl').value = p.image || '';
      document.getElementById('editProdActive').value = String(p.active);
      resolveMediaUrl(p.image).then(u => {
        const w = document.getElementById('editProdPreviewWrap');
        if (u) {
          document.getElementById('editProdPreview').src = u;
          w.style.display = 'block';
        } else {
          w.style.display = 'none';
        }
      });
    } else {
      const firstCat = state.categories[0];
      document.getElementById('apModalTitle').textContent = 'افزودن محصول جدید';
      document.getElementById('editProdId').value = '';
      catSel.value = firstCat ? firstCat.id : '';
      document.getElementById('editProdTitle').value = firstCat ? firstCat.name : '';
      document.getElementById('editProdDesc').value = firstCat ? firstCat.description : '';
      document.getElementById('editProdDims').value = firstCat ? firstCat.dimensionsText : '';
      document.getElementById('editProdImgUrl').value = '';
      document.getElementById('editProdActive').value = 'true';
      document.getElementById('editProdPreviewWrap').style.display = 'none';
    }
    openModal('adminProductModal');
  }

  async function saveAdminProduct(e) {
    e.preventDefault();
    const idVal = document.getElementById('editProdId').value;
    const catId = document.getElementById('editProdCat').value;
    const title = document.getElementById('editProdTitle').value.trim();
    const desc = document.getElementById('editProdDesc').value.trim();
    const dimsStr = document.getElementById('editProdDims').value.trim();
    const dimsArr = parseDimsInput(dimsStr);
    const active = document.getElementById('editProdActive').value === 'true';
    let imgUrl = document.getElementById('editProdImgUrl').value.trim();

    const fileInput = document.getElementById('editProdFile');
    if (fileInput.files && fileInput.files[0]) {
      const file = fileInput.files[0];
      if (!file.type.startsWith('image/')) {
        toast('فقط فایل تصویری مجاز است.', true);
        return;
      }
      if (file.size > MAX_IMG_BYTES) {
        toast('حجم تصویر نباید بیشتر از ۵ مگابایت باشد.', true);
        return;
      }
      imgUrl = await saveBlobToIDB(`prod_${Date.now()}_${randomHex(4)}`, file);
    }

    if (!imgUrl) {
      toast('لطفاً یک تصویر آپلود کنید یا مسیر تصویر را وارد نمایید.', true);
      return;
    }

    const record = {
      id: idVal ? Number(idVal) : Date.now(),
      categoryId: catId,
      title,
      description: desc,
      dimensions: dimsArr,
      dimensionsText: dimsArr.join('، '),
      image: imgUrl,
      active
    };

    if (idVal) {
      state.products = state.products.map(p => p.id === record.id ? record : p);
      saveState(`ویرایش محصول (${title})`);
    } else {
      state.products.unshift(record);
      saveState(`افزودن محصول جدید (${title})`);
    }

    closeModal('adminProductModal');
    renderAllAdminTabs();
    renderBrandAndShell();
    renderHomeProducts();
    toast('محصول با موفقیت ذخیره شد.');
  }

  function openAdminCategoryModal(catId = null) {
    document.getElementById('editCatCoverFile').value = '';
    if (catId) {
      const c = getCategory(catId);
      if (!c) return;
      document.getElementById('acModalTitle').textContent = 'ویرایش دسته‌بندی';
      document.getElementById('editCatId').value = c.id;
      document.getElementById('editCatName').value = c.name;
      document.getElementById('editCatRange').value = c.colorRange || '';
      document.getElementById('editCatDesc').value = c.description || '';
      document.getElementById('editCatDims').value = c.dimensionsText || (c.dimensions || []).join('، ');
      document.getElementById('editCatCover').value = c.coverImage || '';
    } else {
      document.getElementById('acModalTitle').textContent = 'افزودن دسته‌بندی جدید';
      document.getElementById('editCatId').value = '';
      document.getElementById('editCatName').value = '';
      document.getElementById('editCatRange').value = '';
      document.getElementById('editCatDesc').value = '';
      document.getElementById('editCatDims').value = '';
      document.getElementById('editCatCover').value = '';
    }
    openModal('adminCategoryModal');
  }

  async function saveAdminCategory(e) {
    e.preventDefault();
    const existingId = document.getElementById('editCatId').value;
    const name = document.getElementById('editCatName').value.trim();
    const colorRange = document.getElementById('editCatRange').value.trim();
    const description = document.getElementById('editCatDesc').value.trim();
    const dimsArr = parseDimsInput(document.getElementById('editCatDims').value);
    const dimsText = dimsArr.join('، ');
    let coverImage = document.getElementById('editCatCover').value.trim();

    const fileInput = document.getElementById('editCatCoverFile');
    if (fileInput.files && fileInput.files[0]) {
      const file = fileInput.files[0];
      if (!file.type.startsWith('image/') || file.size > MAX_IMG_BYTES) {
        toast('فایل کاور باید تصویر و کمتر از ۵ مگابایت باشد.', true);
        return;
      }
      coverImage = await saveBlobToIDB(`cat_${Date.now()}_${randomHex(4)}`, file);
    }

    const id = existingId || `cat_${Date.now()}`;
    const updated = {
      id,
      name,
      shortName: name.replace('آجر پلاک نسوز ', '').replace('آجر پلاک‌های ', ''),
      colorRange,
      description,
      dimensions: dimsArr,
      dimensionsText: dimsText,
      coverImage: coverImage || 'assets/images/bricks/shamoti-01.jpg'
    };

    if (existingId) {
      state.categories = state.categories.map(c => c.id === id ? { ...c, ...updated } : c);
      if (document.getElementById('syncCatToProducts').checked) {
        state.products = state.products.map(p => p.categoryId === id
          ? { ...p, title: name, description, dimensions: dimsArr, dimensionsText: dimsText }
          : p);
      }
      saveState(`ویرایش دسته‌بندی (${name})`);
    } else {
      state.categories.push(updated);
      saveState(`افزودن دسته‌بندی جدید (${name})`);
    }

    closeModal('adminCategoryModal');
    renderAllAdminTabs();
    renderBrandAndShell();
    renderHomeProducts();
    toast('دسته‌بندی ذخیره شد.');
  }

  function openAdminCatalogModal(catlgId = null) {
    const sel = document.getElementById('editCatlgCat');
    sel.innerHTML = `<option value="all">همه دسته‌بندی‌ها</option>` +
      state.categories.map(c => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join('');
    document.getElementById('editCatlgFile').value = '';

    if (catlgId) {
      const item = state.catalogs.find(c => c.id === catlgId);
      if (!item) return;
      document.getElementById('catlgModalTitle').textContent = 'ویرایش کاتالوگ';
      document.getElementById('editCatlgId').value = item.id;
      document.getElementById('editCatlgTitle').value = item.title;
      sel.value = item.categoryId || 'all';
      document.getElementById('editCatlgDesc').value = item.description || '';
      document.getElementById('editCatlgUrl').value = item.fileUrl || '';
    } else {
      document.getElementById('catlgModalTitle').textContent = 'آپلود و افزودن کاتالوگ جدید';
      document.getElementById('editCatlgId').value = '';
      document.getElementById('editCatlgTitle').value = '';
      sel.value = 'all';
      document.getElementById('editCatlgDesc').value = '';
      document.getElementById('editCatlgUrl').value = '';
    }
    openModal('adminCatalogModal');
  }

  async function saveAdminCatalog(e) {
    e.preventDefault();
    const idVal = document.getElementById('editCatlgId').value;
    const title = document.getElementById('editCatlgTitle').value.trim();
    const categoryId = document.getElementById('editCatlgCat').value;
    const cat = getCategory(categoryId);
    const description = document.getElementById('editCatlgDesc').value.trim();
    let fileUrl = document.getElementById('editCatlgUrl').value.trim();
    let fileName = 'ghasre-ajori-catalog.pdf';
    let fileSize = 'لینک مستقیم';

    const fileInput = document.getElementById('editCatlgFile');
    if (fileInput.files && fileInput.files[0]) {
      const file = fileInput.files[0];
      const allowed = ['application/pdf', 'image/jpeg', 'image/png', 'image/webp'];
      if (!allowed.includes(file.type)) {
        toast('فقط فایل PDF یا تصویر مجاز است.', true);
        return;
      }
      if (file.size > MAX_PDF_BYTES) {
        toast('حجم فایل کاتالوگ نباید بیشتر از ۱۵ مگابایت باشد.', true);
        return;
      }
      fileUrl = await saveBlobToIDB(`catlg_${Date.now()}_${randomHex(4)}`, file);
      fileName = file.name;
      fileSize = `${(file.size / (1024 * 1024)).toFixed(2)} مگابایت`;
    } else if (!fileUrl) {
      fileSize = 'نسخه چاپی خودکار';
    }

    const record = {
      id: idVal || `catlg-${Date.now()}`,
      title,
      categoryId,
      categoryLabel: cat ? cat.name : 'همه دسته‌بندی‌ها',
      description,
      fileName,
      fileType: fileUrl ? 'uploaded' : 'printable',
      fileSize,
      fileUrl,
      updatedAt: new Date().toLocaleDateString('fa-IR')
    };

    if (idVal) {
      state.catalogs = state.catalogs.map(c => c.id === idVal ? { ...c, ...record } : c);
      saveState(`ویرایش کاتالوگ (${title})`);
    } else {
      state.catalogs.unshift(record);
      saveState(`آپلود/افزودن کاتالوگ (${title})`);
    }

    closeModal('adminCatalogModal');
    renderAllAdminTabs();
    renderCatalogsView();
    toast('کاتالوگ با موفقیت ذخیره شد.');
  }

  async function saveAppearanceForm(e) {
    e.preventDefault();
    const b = state.brand;
    b.name = document.getElementById('apBrandName').value.trim() || b.name;
    b.showroomName = document.getElementById('apShowroomName').value.trim() || b.showroomName;
    b.topBarText = document.getElementById('apTopBar').value.trim();
    b.heroEyebrow = document.getElementById('apHeroEyebrow').value.trim();
    b.heroTitle = document.getElementById('apHeroTitle').value.trim();
    b.heroSubtitle = document.getElementById('apHeroSubtitle').value.trim();
    b.heroImagePrimary = document.getElementById('apHeroImg1').value.trim() || b.heroImagePrimary;
    b.heroImageSecondary = document.getElementById('apHeroImg2').value.trim() || b.heroImageSecondary;
    b.heroImageTertiary = document.getElementById('apHeroImg3').value.trim() || b.heroImageTertiary;
    b.aboutTitle = document.getElementById('apAboutTitle').value.trim();
    b.aboutText = document.getElementById('apAboutText').value.trim();
    b.footerNote = document.getElementById('apFooterNote').value.trim();

    const logoInput = document.getElementById('apLogoUpload');
    if (logoInput.files && logoInput.files[0]) {
      const f = logoInput.files[0];
      if (!f.type.startsWith('image/') || f.size > 2 * 1024 * 1024) {
        toast('لوگو باید تصویر و کمتر از ۲ مگابایت باشد.', true);
        return;
      }
      b.logo = await saveBlobToIDB(`logo_${Date.now()}`, f);
      logoInput.value = '';
    }

    saveState('ویرایش لوگو و متون ظاهری سایت');
    await renderBrandAndShell();
    toast('تغییرات ظاهری سایت ذخیره شد.');
  }

  async function saveShowcaseCards() {
    const cards = state.brand.showcaseCards || [];
    for (let i = 0; i < cards.length; i++) {
      const t = document.querySelector(`.sc-title[data-idx="${i}"]`);
      const s = document.querySelector(`.sc-sub[data-idx="${i}"]`);
      const im = document.querySelector(`.sc-img[data-idx="${i}"]`);
      const fi = document.querySelector(`.sc-file[data-idx="${i}"]`);
      if (t) cards[i].title = t.value.trim();
      if (s) cards[i].subtitle = s.value.trim();
      if (im) cards[i].image = im.value.trim();
      if (fi && fi.files && fi.files[0]) {
        const f = fi.files[0];
        if (f.type.startsWith('image/') && f.size <= MAX_IMG_BYTES) {
          cards[i].image = await saveBlobToIDB(`sc_${i}_${Date.now()}`, f);
        }
      }
    }
    saveState('ویرایش تصاویر و متون کارت‌های کاربرد معماری');
    await renderBrandAndShell();
    renderAllAdminTabs();
    toast('کارت‌های کاربرد معماری ذخیره شدند.');
  }

  function saveContactSettings(e) {
    e.preventDefault();
    state.contact.address = document.getElementById('ctAddress').value.trim();
    state.contact.workingHours = document.getElementById('ctHours').value.trim();
    state.contact.mapUrl = document.getElementById('ctMapUrl').value.trim();
    state.contact.whatsapp = document.getElementById('ctWhatsapp').value.trim();
    state.contact.instagram = document.getElementById('ctInstagram').value.trim();
    state.contact.telegram = document.getElementById('ctTelegram').value.trim();

    const labels = document.querySelectorAll('.ph-label');
    const displays = document.querySelectorAll('.ph-display');
    const raws = document.querySelectorAll('.ph-raw');
    const phones = [];
    for (let i = 0; i < labels.length; i++) {
      const display = displays[i].value.trim();
      const raw = raws[i].value.trim();
      if (display && raw) {
        phones.push({ label: labels[i].value.trim() || 'شماره تماس', display, raw });
      }
    }
    if (phones.length) state.contact.phones = phones;

    saveState('ویرایش آدرس و شماره‌های تماس نمایشگاه');
    renderBrandAndShell();
    toast('اطلاعات تماس با موفقیت بروزرسانی شد.');
  }

  async function handleChangeCredentials(e) {
    e.preventDefault();
    const curPass = document.getElementById('secCurrentPass').value;
    const newUser = document.getElementById('secNewUser').value.trim();
    const newPass = document.getElementById('secNewPass').value;
    const newRoute = document.getElementById('secSecretRoute').value.trim().replace(/^#/, '');

    const currentHash = await pbkdf2HashHex(curPass, state.security.salt, state.security.iterations || 120000);
    if (!timingSafeEqual(currentHash, state.security.passwordHash)) {
      toast('رمز عبور فعلی نادرست است.', true);
      return;
    }
    if (newPass.length < 10) {
      toast('رمز عبور جدید باید حداقل ۱۰ کاراکتر باشد.', true);
      return;
    }

    const newSalt = `ghasre-${randomHex(12)}`;
    const newHash = await pbkdf2HashHex(newPass, newSalt, 120000);
    state.security = {
      username: newUser,
      passwordHash: newHash,
      salt: newSalt,
      iterations: 120000,
      secretRoute: newRoute || 'ghasre-panel-94'
    };
    saveState('تغییر ایمن نام کاربری، رمز عبور و مسیر مخفی پنل');
    document.getElementById('secCurrentPass').value = '';
    document.getElementById('secNewPass').value = '';
    renderAllAdminTabs();
    toast('نام کاربری و رمز عبور جدید با رمزنگاری PBKDF2 ذخیره شد.');
  }

  async function exportSiteDataJson() {
    // Convert any local idb:// blobs into portable data URLs for public publishing
    const copy = JSON.parse(JSON.stringify(state));
    async function inlineIfIdb(val) {
      if (typeof val === 'string' && val.startsWith('idb://')) {
        const blob = await loadBlobFromIDB(val.slice(6));
        if (blob) return await fileToDataUrl(blob);
      }
      return val;
    }
    copy.brand.logo = await inlineIfIdb(copy.brand.logo);
    copy.brand.heroImagePrimary = await inlineIfIdb(copy.brand.heroImagePrimary);
    copy.brand.heroImageSecondary = await inlineIfIdb(copy.brand.heroImageSecondary);
    copy.brand.heroImageTertiary = await inlineIfIdb(copy.brand.heroImageTertiary);
    for (const sc of (copy.brand.showcaseCards || [])) sc.image = await inlineIfIdb(sc.image);
    for (const c of copy.categories) c.coverImage = await inlineIfIdb(c.coverImage);
    for (const p of copy.products) p.image = await inlineIfIdb(p.image);
    for (const cg of copy.catalogs) cg.fileUrl = await inlineIfIdb(cg.fileUrl);

    const blob = new Blob([JSON.stringify(copy, null, 2)], { type: 'application/json;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'site-data.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    toast('فایل site-data.json دانلود شد؛ برای انتشار عمومی آن را در پوشه data/ روی گیت‌هاب جایگزین کنید.');
  }

  function exportQuotesCsv() {
    const headers = ['تاریخ', 'نام مشتری', 'شماره تماس', 'محصول', 'ابعاد', 'متراژ', 'شهر', 'توضیحات', 'وضعیت'];
    const rows = state.quotes.map(q => [q.date, q.name, q.phone, q.category, q.dimension, q.area, q.city, q.note, q.status]);
    const csv = '\uFEFF' + [headers, ...rows]
      .map(r => r.map(v => `"${String(v ?? '').replace(/"/g, '""')}"`).join(','))
      .join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'ghasre-ajori-quotes.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    toast('فایل اکسل (CSV) درخواست‌ها دانلود شد.');
  }

  /* -------------------- Global Event Wiring (Zero Inline Handlers) -------------------- */
  function bindEvents() {
    // Drawer open/close
    document.getElementById('openDrawerBtn').addEventListener('click', openDrawer);
    document.getElementById('closeDrawerBtn').addEventListener('click', closeDrawer);
    document.getElementById('drawerBackdrop').addEventListener('click', closeDrawer);

    // Drawer search submit
    document.getElementById('drawerSearchForm').addEventListener('submit', e => {
      e.preventDefault();
      const q = document.getElementById('drawerSearchInput').value.trim();
      navigateTo('search', { query: q });
    });

    // Scroll to products button
    document.getElementById('scrollProductsBtn').addEventListener('click', () => {
      document.getElementById('productsSection').scrollIntoView({ behavior: 'smooth' });
    });

    // Home inline search & page search
    document.getElementById('homeProductSearch').addEventListener('input', renderHomeProducts);
    document.getElementById('pageSearchInput').addEventListener('input', () => renderSearchView());
    document.getElementById('clearPageSearchBtn').addEventListener('click', () => {
      document.getElementById('pageSearchInput').value = '';
      renderSearchView('');
    });

    // Quote forms category -> dimension sync
    document.getElementById('hqCategory').addEventListener('change', e => {
      updateDimSelect(e.target, document.getElementById('hqDim'));
    });
    document.getElementById('cqCategory').addEventListener('change', e => {
      updateDimSelect(e.target, document.getElementById('cqDim'));
    });
    document.getElementById('homeQuoteForm').addEventListener('submit', e => {
      e.preventDefault();
      handleQuoteSubmit(e.target);
    });
    document.getElementById('contactQuoteForm').addEventListener('submit', e => {
      e.preventDefault();
      handleQuoteSubmit(e.target);
    });

    // Compare toolbar & slider
    document.getElementById('openPickerBtn').addEventListener('click', openComparePicker);
    document.getElementById('resetCompareBtn').addEventListener('click', () => {
      compareIds = [];
      updateCompareBadges();
      renderCompareView();
      toast('لیست مقایسه پاک شد.');
    });
    document.getElementById('splitRange').addEventListener('input', e => updateSplitSlider(e.target.value));

    // Secret Admin Triggers:
    // 1. Keyboard shortcut: Ctrl + Shift + L
    document.addEventListener('keydown', e => {
      if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        openAdminPortal();
      }
      if (e.key === 'Escape') {
        closeDrawer();
        document.querySelectorAll('.modal-overlay.open').forEach(m => closeModal(m.id));
      }
    });

    // 2. Mobile secret tap: 5 quick taps on footer copyright text
    document.getElementById('footerCopyright').addEventListener('click', () => {
      copyrightTaps++;
      clearTimeout(copyrightTapTimer);
      copyrightTapTimer = setTimeout(() => { copyrightTaps = 0; }, 1600);
      if (copyrightTaps >= 5) {
        copyrightTaps = 0;
        openAdminPortal();
      }
    });

    // 3. Hash route check (including secret route)
    window.addEventListener('hashchange', handleHashRoute);

    // Admin forms & buttons
    document.getElementById('adminLoginForm').addEventListener('submit', handleAdminLogin);
    document.getElementById('exitLoginBtn').addEventListener('click', closeAdminPortal);
    document.getElementById('returnToSiteBtn').addEventListener('click', closeAdminPortal);
    document.getElementById('adminLogoutBtn').addEventListener('click', () => logoutAdmin());
    document.getElementById('exportPublishJsonBtn').addEventListener('click', exportSiteDataJson);
    document.getElementById('backupExportBtn').addEventListener('click', exportSiteDataJson);
    document.getElementById('exportQuotesCsvBtn').addEventListener('click', exportQuotesCsv);
    document.getElementById('adminProdCatFilter').addEventListener('change', renderAllAdminTabs);
    document.getElementById('addProductBtn').addEventListener('click', () => openAdminProductModal(null));
    document.getElementById('addCategoryBtn').addEventListener('click', () => openAdminCategoryModal(null));
    document.getElementById('addCatalogBtn').addEventListener('click', () => openAdminCatalogModal(null));
    document.getElementById('adminProductForm').addEventListener('submit', saveAdminProduct);
    document.getElementById('adminCategoryForm').addEventListener('submit', saveAdminCategory);
    document.getElementById('adminCatalogForm').addEventListener('submit', saveAdminCatalog);
    document.getElementById('appearanceForm').addEventListener('submit', saveAppearanceForm);
    document.getElementById('saveShowcaseCardsBtn').addEventListener('click', saveShowcaseCards);
    document.getElementById('contactSettingsForm').addEventListener('submit', saveContactSettings);
    document.getElementById('changeCredsForm').addEventListener('submit', handleChangeCredentials);

    // Auto-fill product modal defaults when changing category on NEW product
    document.getElementById('editProdCat').addEventListener('change', e => {
      if (!document.getElementById('editProdId').value) {
        const cat = getCategory(e.target.value);
        if (cat) {
          document.getElementById('editProdTitle').value = cat.name;
          document.getElementById('editProdDesc').value = cat.description;
          document.getElementById('editProdDims').value = cat.dimensionsText;
        }
      }
    });

    // Live image preview in product modal
    document.getElementById('editProdFile').addEventListener('change', e => {
      const f = e.target.files?.[0];
      if (!f) return;
      document.getElementById('editProdPreview').src = URL.createObjectURL(f);
      document.getElementById('editProdPreviewWrap').style.display = 'block';
    });

    // Hero image direct file uploads
    document.querySelectorAll('.hero-img-upload').forEach(inp => {
      inp.addEventListener('change', async e => {
        const f = e.target.files?.[0];
        if (!f || !f.type.startsWith('image/') || f.size > MAX_IMG_BYTES) {
          toast('تصویر نامعتبر یا حجیم‌تر از ۵ مگابایت است.', true);
          return;
        }
        const idbUrl = await saveBlobToIDB(`hero_${Date.now()}_${randomHex(4)}`, f);
        document.getElementById(e.target.getAttribute('data-target')).value = idbUrl;
        toast('تصویر بنر بارگذاری شد؛ برای اعمال نهایی دکمه ذخیره را بزنید.');
      });
    });

    // Add phone row button
    document.getElementById('addPhoneRowBtn').addEventListener('click', () => {
      state.contact.phones.push({ label: 'خط جدید', display: '', raw: '' });
      renderAdminPhoneRows();
    });

    // Backup import JSON
    document.getElementById('backupImportInput').addEventListener('change', async e => {
      const f = e.target.files?.[0];
      if (!f) return;
      try {
        const txt = await f.text();
        const parsed = JSON.parse(txt);
        if (!parsed.categories || !parsed.products) throw new Error('ساختار فایل نامعتبر است.');
        state = parsed;
        ensureStateIntegrity();
        saveState('بازیابی کامل اطلاعات از فایل بکاپ JSON');
        renderAllAdminTabs();
        renderBrandAndShell();
        renderHomeProducts();
        toast('اطلاعات با موفقیت بازیابی شد.');
      } catch (err) {
        toast('خطا در خواندن فایل بکاپ JSON.', true);
      }
      e.target.value = '';
    });

    // Reset factory
    document.getElementById('resetFactoryBtn').addEventListener('click', () => {
      if (!confirm('آیا از بازگردانی تمام اطلاعات به نسخه پیش‌فرض مطمئن هستید؟')) return;
      localStorage.removeItem(STORAGE_KEY);
      state = cloneDefault();
      ensureStateIntegrity();
      saveState('بازگردانی اطلاعات به نسخه اولیه');
      renderAllAdminTabs();
      renderBrandAndShell();
      renderHomeProducts();
      toast('اطلاعات به نسخه پیش‌فرض بازگردانی شد.');
    });

    // Activity heartbeat while in admin
    ['click', 'keydown'].forEach(ev => {
      document.getElementById('adminApp').addEventListener(ev, refreshSessionActivity);
    });

    // Delegated click handler across the entire document
    document.addEventListener('click', e => {
      const target = e.target.closest('button, a, .brick-media, .brick-title, .modal-overlay');
      if (!target) return;

      // Close modal when clicking backdrop
      if (target.classList.contains('modal-overlay') && e.target === target) {
        closeModal(target.id);
        return;
      }

      const closeM = target.getAttribute('data-close-modal');
      if (closeM) closeModal(closeM);

      const nav = target.getAttribute('data-nav');
      if (nav) {
        e.preventDefault();
        navigateTo(nav);
        return;
      }

      const selectCat = target.getAttribute('data-select-cat');
      if (selectCat) {
        activeCategoryFilter = selectCat;
        renderHomeProducts();
        document.getElementById('productsSection').scrollIntoView({ behavior: 'smooth' });
        return;
      }

      const filterCat = target.getAttribute('data-filter-cat');
      if (filterCat) {
        activeCategoryFilter = filterCat;
        renderHomeProducts();
        return;
      }

      const toggleComp = target.getAttribute('data-toggle-compare');
      if (toggleComp) {
        e.stopPropagation();
        toggleCompareItem(toggleComp);
        return;
      }

      const modalComp = target.getAttribute('data-modal-compare');
      if (modalComp) {
        toggleCompareItem(modalComp);
        openProductDetail(modalComp);
        return;
      }

      const detailId = target.getAttribute('data-open-detail');
      if (detailId) {
        openProductDetail(detailId);
        return;
      }

      const quickSearch = target.getAttribute('data-quick-search');
      if (quickSearch) {
        renderSearchView(quickSearch);
        return;
      }

      const light = target.getAttribute('data-light');
      if (light) {
        compareLightMode = light;
        document.querySelectorAll('[data-light]').forEach(b => {
          b.className = b.getAttribute('data-light') === light ? 'btn btn-sm btn-dark' : 'btn btn-sm btn-outline';
        });
        renderCompareView();
        return;
      }

      if (target.getAttribute('data-open-picker')) {
        openComparePicker();
        return;
      }

      const pickerCat = target.getAttribute('data-picker-cat');
      if (pickerCat) {
        pickerCatFilter = pickerCat;
        renderComparePickerGrid();
        return;
      }

      const pickBrick = target.getAttribute('data-pick-brick');
      if (pickBrick) {
        toggleCompareItem(pickBrick);
        renderComparePickerGrid();
        return;
      }

      const remComp = target.getAttribute('data-remove-compare');
      if (remComp) {
        toggleCompareItem(remComp);
        return;
      }

      const dlCatlg = target.getAttribute('data-download-catalog');
      if (dlCatlg) {
        downloadCatalog(dlCatlg);
        return;
      }

      const quoteCat = target.getAttribute('data-quote-cat');
      if (quoteCat) {
        closeModal('productDetailModal');
        navigateTo('contact');
        const sel = document.getElementById('cqCategory');
        if (sel && getCategory(quoteCat)) {
          sel.value = quoteCat;
          updateDimSelect(sel, document.getElementById('cqDim'));
        }
        return;
      }

      const copyPhone = target.getAttribute('data-copy-phone');
      if (copyPhone) {
        navigator.clipboard?.writeText(copyPhone)
          .then(() => toast(`شماره ${copyPhone} کپی شد.`))
          .catch(() => toast(copyPhone));
        return;
      }

      // Admin delegated actions
      const adminTab = target.getAttribute('data-admin-tab');
      if (adminTab) {
        switchAdminTab(adminTab);
        return;
      }

      const editProd = target.getAttribute('data-admin-edit-prod');
      if (editProd) {
        openAdminProductModal(editProd);
        return;
      }

      const delProd = target.getAttribute('data-admin-del-prod');
      if (delProd) {
        if (confirm('این محصول حذف شود؟')) {
          state.products = state.products.filter(p => p.id !== Number(delProd));
          compareIds = compareIds.filter(id => id !== Number(delProd));
          saveState('حذف یک محصول');
          renderAllAdminTabs();
          renderHomeProducts();
          toast('محصول حذف شد.');
        }
        return;
      }

      const editCat = target.getAttribute('data-admin-edit-cat');
      if (editCat) {
        openAdminCategoryModal(editCat);
        return;
      }

      const delCat = target.getAttribute('data-admin-del-cat');
      if (delCat) {
        if (state.categories.length <= 1) {
          toast('حداقل یک دسته‌بندی باید باقی بماند.', true);
          return;
        }
        if (confirm('این دسته‌بندی حذف شود؟')) {
          state.categories = state.categories.filter(c => c.id !== delCat);
          saveState('حذف دسته‌بندی');
          renderAllAdminTabs();
          renderHomeProducts();
          toast('دسته‌بندی حذف شد.');
        }
        return;
      }

      const editCatlg = target.getAttribute('data-admin-edit-catlg');
      if (editCatlg) {
        openAdminCatalogModal(editCatlg);
        return;
      }

      const delCatlg = target.getAttribute('data-admin-del-catlg');
      if (delCatlg) {
        if (confirm('این کاتالوگ حذف شود؟')) {
          state.catalogs = state.catalogs.filter(c => c.id !== delCatlg);
          saveState('حذف کاتالوگ');
          renderAllAdminTabs();
          renderCatalogsView();
          toast('کاتالوگ حذف شد.');
        }
        return;
      }

      const remPhone = target.getAttribute('data-remove-phone');
      if (remPhone !== null && remPhone !== undefined) {
        state.contact.phones.splice(Number(remPhone), 1);
        renderAdminPhoneRows();
        return;
      }

      const delQuote = target.getAttribute('data-del-quote');
      if (delQuote) {
        if (confirm('این درخواست استعلام حذف شود؟')) {
          state.quotes = state.quotes.filter(q => q.id !== Number(delQuote));
          saveState('حذف درخواست استعلام');
          renderAllAdminTabs();
          toast('درخواست حذف شد.');
        }
        return;
      }
    });

    // Delegated change handler for quote statuses
    document.addEventListener('change', e => {
      const qId = e.target.getAttribute('data-quote-status');
      if (qId) {
        const item = state.quotes.find(q => q.id === Number(qId));
        if (item) {
          item.status = e.target.value;
          saveState(`تغییر وضعیت استعلام ${item.name} به ${item.status}`);
          renderAllAdminTabs();
          toast('وضعیت درخواست بروزرسانی شد.');
        }
      }
    });
  }

  function handleHashRoute() {
    const hash = window.location.hash.replace(/^#\/?/, '').trim();
    const secret = state?.security?.secretRoute || 'ghasre-panel-94';
    if (hash === secret) {
      openAdminPortal();
      return;
    }
    if (['home', 'search', 'compare', 'catalogs', 'contact'].includes(hash)) {
      navigateTo(hash, { skipHash: true });
    }
  }

  /* -------------------- Bootstrap -------------------- */
  async function init() {
    await loadInitialState();
    bindEvents();
    await renderBrandAndShell();
    renderHomeProducts();
    handleHashRoute();
  }

  document.addEventListener('DOMContentLoaded', init);
})();
