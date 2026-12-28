/**
 * RideSync (SSN / SNUC) — Minimalist PWA Controller
 * Leaving SSN Main Gate only · Preferred App · Custom Destination & Departure
 * One-time geofence verification · Auto-polling Radar · Pre-departure Check-In
 */

import { api, RoomSocket } from './api.js';
import { demoApi, getDemoUser, initDemoSandbox, switchDemoUser } from './demo.js';
import { buildSafetySummary, buildWhatsAppBridge } from './helpers.js';

const STORAGE_KEYS = {
  CATALOG: 'ridesync_catalog_v12',
  ROOM: 'ridesync_active_room_v12',
  THEME: 'ridesync_theme',
};

const SNUC_EMAIL_RE = /^[a-zA-Z][a-zA-Z.]*[0-9]{8}@snuchennai\.edu\.in$/i;
const INDIAN_MOBILE_RE = /^[6-9][0-9]{9}$/;
const PASSCODE_RE = /^[0-9]{4}$/;

const RADAR_POLL_MS = 18000;

const state = {
  demoMode: false,
  authConfig: null,
  user: null,
  catalog: null,
  activeTab: 'browse',
  loginState: {
    step: 'phone',
    phone: '',
    exists: false,
    needsPasscodeSetup: true,
  },
  activeDm: {
    reqId: null,
    data: null,
    pollTimer: null,
  },
  browseFilters: {
    spot_code: '',
    ride_id: '',
    search: '',
  },
  deepTab: null,
  publicRides: [],
  pulse: null,
  radar: {
    my_ride: null,
    merge_suggestions: [],
    incoming_requests: [],
    outgoing_requests: [],
    waitlist_rides: [],
  },
  lastSignalCount: 0,
  radarInitialized: false,
  pollTimer: null,
  room: null,
  roomSocket: null,
  offline: !navigator.onLine,
};

const svc = () => (state.demoMode ? demoApi : api);

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

const icon = (name, size = 'sm') =>
  `<svg class="ico ico-${size}" aria-hidden="true"><use href="#ico-${name}"/></svg>`;

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function showToast(message, type = 'info') {
  const container = $('#toast-container');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  container.appendChild(el);
  window.setTimeout(() => {
    el.style.opacity = '0';
    window.setTimeout(() => el.remove(), 200);
  }, 3200);
}

function formatTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function formatWindow(startIso, endIso) {
  const s = new Date(startIso);
  const e = new Date(endIso);
  if (Number.isNaN(s.getTime())) return '';
  const today = new Date();
  const isToday = s.toDateString() === today.toDateString();
  const day = isToday ? '' : `${s.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' })} · `;
  const t1 = s.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const t2 = Number.isNaN(e.getTime()) ? '' : e.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return t2 ? `${day}${t1}–${t2}` : `${day}${t1}`;
}

function toDatetimeLocalValue(date) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function formatTtl(expiresIso) {
  if (!expiresIso) return '';
  const diffMs = new Date(expiresIso).getTime() - Date.now();
  if (Number.isNaN(diffMs) || diffMs <= 0) return 'Expiring soon';
  const mins = Math.round(diffMs / 60000);
  if (mins < 60) return `~${mins}m left`;
  return `~${(mins / 60).toFixed(1).replace(/\.0$/, '')}h left`;
}

async function copyText(text, okMsg = 'Copied') {
  try {
    await navigator.clipboard.writeText(text);
    showToast(okMsg);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    showToast(okMsg);
  }
}

/* ======================== SW, NOTIFICATIONS & POLLING ======================== */
function initServiceWorkerAndNetwork() {
  if ('serviceWorker' in navigator) {
    const hadController = Boolean(navigator.serviceWorker.controller);
    let reloadedForSw = false;
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      if (!hadController || reloadedForSw) return;
      reloadedForSw = true;
      window.location.reload();
    });
    navigator.serviceWorker
      .register('/sw.js', { scope: '/', updateViaCache: 'none' })
      .then((reg) => reg.update().catch(() => {}))
      .catch(() => {});
  }
  const syncOnline = () => {
    state.offline = !navigator.onLine;
    $('#offline-banner').classList.toggle('hidden', !state.offline);
    if (!state.offline && state.user && !state.demoMode) refreshAllData();
  };
  window.addEventListener('online', syncOnline);
  window.addEventListener('offline', syncOnline);
  document.addEventListener('visibilitychange', () => {
    const inApp = !$('#app-shell').classList.contains('hidden');
    if (document.visibilityState === 'visible' && state.user && !state.demoMode && !state.offline && inApp) {
      loadMyRadar({ silent: true });
      startRadarPolling();
    } else {
      stopRadarPolling();
    }
  });
  syncOnline();
}

function startRadarPolling() {
  stopRadarPolling();
  if (!state.user || state.offline || document.visibilityState !== 'visible') return;
  state.pollTimer = window.setInterval(() => {
    if (state.user && !state.offline && document.visibilityState === 'visible') {
      loadMyRadar({ silent: true });
    }
  }, RADAR_POLL_MS);
}

function stopRadarPolling() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

function urlBase64ToUint8Array(base64String) {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
  const raw = window.atob(base64);
  const output = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) output[i] = raw.charCodeAt(i);
  return output;
}

async function syncPushSubscription({ interactive = false } = {}) {
  if (state.demoMode || state.offline || !state.user) return false;
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) {
    return false;
  }
  if (Notification.permission !== 'granted') return false;

  const vapidKey = state.authConfig?.vapid_public_key || '';
  if (!state.authConfig?.push_enabled || !vapidKey) return false;

  try {
    const reg = await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (!sub) {
      sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(vapidKey),
      });
    }
    await api.subscribePush(sub.toJSON());
    return true;
  } catch {
    if (interactive) showToast('Could not enable background alerts on this device.', 'warn');
    return false;
  }
}

async function removePushSubscription() {
  if (state.demoMode || !('serviceWorker' in navigator) || !('PushManager' in window)) return;
  try {
    const reg = await navigator.serviceWorker.ready;
    const sub = await reg.pushManager.getSubscription();
    if (sub) {
      const endpoint = sub.endpoint;
      await api.unsubscribePush(endpoint).catch(() => {});
      await sub.unsubscribe().catch(() => {});
    }
  } catch { /* ignore */ }
}

function updateNotifButton() {
  const btn = $('#btn-enable-notifs');
  if (!('Notification' in window) || Notification.permission !== 'default') {
    btn.classList.add('hidden');
    return;
  }
  btn.classList.remove('hidden');
}

function maybeNotifyNewRadarSignal(newCount) {
  if (state.radarInitialized && newCount > state.lastSignalCount) {
    if ('Notification' in window && Notification.permission === 'granted' && document.hidden) {
      new Notification('RideSync', {
        body: 'New ride request or update in My Rides.',
        icon: '/static/icons/icon-192.png',
      });
    } else if (state.activeTab !== 'radar') {
      showToast('New request in My Rides');
    }
  }
  state.lastSignalCount = newCount;
  state.radarInitialized = true;
}

function applyTheme(theme) {
  const isDark = theme === 'dark';
  document.documentElement.dataset.theme = isDark ? 'dark' : 'light';
  try { localStorage.setItem(STORAGE_KEYS.THEME, isDark ? 'dark' : 'light'); } catch { /* ignore */ }
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', isDark ? '#1b1d1c' : '#f5f5f2');
  const ico = $('#theme-ico-svg');
  if (ico) ico.innerHTML = `<use href="#ico-${isDark ? 'sun' : 'moon'}"/>`;
}

function initTheme() {
  let saved = 'dark';
  try { saved = localStorage.getItem(STORAGE_KEYS.THEME) || 'dark'; } catch { /* ignore */ }
  applyTheme(saved);
}

/* ======================== BOOTSTRAP & GATES ======================== */
async function bootstrap() {
  initTheme();
  initServiceWorkerAndNetwork();
  bindGlobalEvents();
  updateNotifButton();

  // Read shareable deep links: /?spot=CODE&ride=ID
  const urlParams = new URLSearchParams(window.location.search);
  const authError = urlParams.get('auth_error');
  const deepSpot = urlParams.get('spot');
  const deepRide = urlParams.get('ride');
  const deepTab = urlParams.get('tab');
  if (deepSpot) state.browseFilters.spot_code = deepSpot;
  if (deepRide) state.browseFilters.ride_id = deepRide;
  if (deepTab && ['browse', 'post', 'radar', 'room'].includes(deepTab)) state.deepTab = deepTab;
  if (authError) {
    const banner = $('#auth-error-banner');
    banner.textContent = authError;
    banner.classList.remove('hidden');
  }
  if (authError || deepSpot || deepRide || deepTab) {
    window.history.replaceState({}, '', '/');
  }

  try {
    const cachedCatalog = localStorage.getItem(STORAGE_KEYS.CATALOG);
    if (cachedCatalog) state.catalog = JSON.parse(cachedCatalog);
    const cachedRoom = localStorage.getItem(STORAGE_KEYS.ROOM);
    if (cachedRoom) state.room = JSON.parse(cachedRoom);
  } catch { /* ignore */ }

  try {
    const [cfg, cat] = await Promise.all([api.getAuthConfig(), api.getCatalog()]);
    state.authConfig = cfg;
    state.catalog = cat;
    try { localStorage.setItem(STORAGE_KEYS.CATALOG, JSON.stringify(cat)); } catch { /* ignore */ }

    populateCatalogControls();

    if (cfg.authenticated && cfg.user) {
      await handlePostAuth(cfg.user);
    } else {
      showAuthGate(cfg);
    }
  } catch {
    if (state.room) {
      populateCatalogControls();
      enterApp({ alias: 'Offline', campus: 'CAMPUS', geofence_verified: true }, true);
      switchTab('room');
      renderRoom();
    } else {
      showAuthGate({ microsoft_auth_configured: false, dev_auth_enabled: true });
      showToast('Server unreachable', 'error');
    }
  }
}

function resetLoginFormToPhone() {
  state.loginState = { step: 'phone', phone: '', exists: false, needsPasscodeSetup: true };
  $('#login-step-phone').classList.remove('hidden');
  $('#login-step-pin').classList.add('hidden');
  $('#auth-error-banner').classList.add('hidden');
  $('#login-pin').value = '';
  $('#login-pin').required = false;
}

function showAuthGate(cfg) {
  state.demoMode = false;
  stopRadarPolling();
  closeDmModal();
  disconnectRoomSocket();
  state.user = null;
  $('#app-shell').classList.add('hidden');
  $('#geo-view').classList.add('hidden');
  $('#demo-banner').classList.add('hidden');
  $('#auth-view').classList.remove('hidden');

  const requireEmail = Boolean(cfg?.require_snuc_email);
  $('#login-email-group').classList.toggle('hidden', !requireEmail);
  $('#login-email').required = requireEmail;
  $('#login-copy').textContent = requireEmail
    ? 'Share rides leaving SSN Main Gate. Sign in with your official SNUC college mail and mobile number.'
    : 'Share rides leaving SSN Main Gate. Enter your mobile number to continue.';

  resetLoginFormToPhone();

  const msBtn = $('#btn-ms-login');
  if (msBtn) msBtn.classList.toggle('hidden', !cfg?.microsoft_auth_configured);
}

function renderAnnouncementBanner() {
  const ann = (state.authConfig?.announcement || '').trim();
  const banner = $('#announcement-banner');
  if (!banner) return;
  if (ann && !state.demoMode) {
    $('#announcement-text').textContent = ann;
    banner.classList.remove('hidden');
  } else {
    banner.classList.add('hidden');
  }
}

function updateDemoBanner(user) {
  $('#demo-active-label').textContent = user.alias;
  const other = user.id === 'demo_user_a' ? 'User B' : 'User A';
  $('#btn-demo-switch').textContent = `Switch to ${other}`;
}

async function enterDemoMode() {
  state.demoMode = true;
  const demoUser = initDemoSandbox();
  $('#demo-banner').classList.remove('hidden');
  updateDemoBanner(demoUser);
  await enterApp(demoUser);
  switchTab('browse', { syncCloud: false });
}

function showGeoGate() {
  if (state.demoMode) {
    showToast('Campus location is simulated in Sandbox Mode');
    return;
  }
  stopRadarPolling();
  $('#auth-view').classList.add('hidden');
  $('#app-shell').classList.add('hidden');
  $('#geo-view').classList.remove('hidden');
  $('#geo-error-banner').classList.add('hidden');

  const geo = state.authConfig?.geofence || {};
  const radiusKm = ((geo.radius_m || 1500) / 1000).toFixed(1).replace(/\.0$/, '');
  $('#geo-radius-label').textContent = `${radiusKm} km`;
  $('#btn-dev-sim-geo').classList.toggle('hidden', !state.authConfig?.dev_auth_enabled);
}

async function handlePostAuth(user) {
  state.user = user;
  const geoRequired = state.authConfig?.geofence?.enabled !== false;
  if (geoRequired && !user.geofence_verified) {
    showGeoGate();
    return;
  }
  await enterApp(user);
}

async function enterApp(user, offlineOnly = false) {
  state.user = user;
  $('#auth-view').classList.add('hidden');
  $('#geo-view').classList.add('hidden');
  $('#app-shell').classList.remove('hidden');
  renderUserHeader();
  renderAnnouncementBanner();
  if (!offlineOnly) {
    await refreshAllData();
    // Honor notification/deep-link tab first, otherwise restore cloud-saved tab
    const hasDeepFilter = Boolean(state.browseFilters.spot_code || state.browseFilters.ride_id);
    const requestedTab = state.deepTab;
    state.deepTab = null;
    const savedTab = requestedTab || user.last_active_tab;
    if (!state.demoMode && !hasDeepFilter && savedTab && savedTab !== 'browse') {
      if (savedTab === 'room' && !state.room) {
        switchTab('browse', { syncCloud: false });
      } else {
        switchTab(savedTab, { syncCloud: false });
      }
    }
    if (!state.demoMode) {
      startRadarPolling();
      syncPushSubscription({ interactive: false });
    }
  }
}

function renderUserHeader() {
  if (!state.user) return;
  $('#user-campus-badge').textContent = state.user.campus || 'CAMPUS';
  $('#user-alias-text').textContent = state.user.alias || 'Student';
  const verified = Boolean(state.user.geofence_verified);
  const geoEnabled = state.authConfig?.geofence?.enabled !== false;
  $('#btn-geo-badge').classList.toggle('hidden', !verified);
  if (verified && state.user.geofence_expires_at) {
    const expStr = formatTime(state.user.geofence_expires_at);
    $('#geo-badge-text').textContent = 'On campus';
    $('#btn-geo-badge').title = `Campus verified until ${expStr}`;
  } else {
    $('#geo-badge-text').textContent = 'On campus';
  }
  $('#geo-reminder-banner').classList.toggle('hidden', !geoEnabled || verified);
}

async function refreshAllData() {
  await Promise.allSettled([loadPulse(), loadPublicRides(), loadMyRadar({ silent: true }), loadActiveRoom()]);
}

/* ======================== ONE-TIME GEOFENCE VERIFICATION ======================== */
async function submitGeofenceCoords(lat, lng, accuracy = null) {
  const errBox = $('#geo-error-banner');
  const btn = $('#btn-verify-location');
  errBox.classList.add('hidden');
  btn.disabled = true;

  try {
    const res = await api.verifyLocation(lat, lng, accuracy);
    state.user = res.user;
    showToast(`Campus verified for ${res.valid_hours || 12}h`);
    await enterApp(res.user);
  } catch (err) {
    errBox.textContent = err.message;
    errBox.classList.remove('hidden');
  } finally {
    btn.disabled = false;
  }
}

function requestBrowserLocationPing() {
  const errBox = $('#geo-error-banner');
  errBox.classList.add('hidden');
  if (!('geolocation' in navigator)) {
    errBox.textContent = 'Geolocation is not supported by this browser.';
    errBox.classList.remove('hidden');
    return;
  }
  const btn = $('#btn-verify-location');
  btn.disabled = true;
  navigator.geolocation.getCurrentPosition(
    (pos) => submitGeofenceCoords(pos.coords.latitude, pos.coords.longitude, pos.coords.accuracy),
    (geoErr) => {
      btn.disabled = false;
      if (geoErr.code === 1) errBox.textContent = 'Location permission denied. Allow it once to verify.';
      else if (geoErr.code === 2) errBox.textContent = 'Could not detect location. Step near a window or enable GPS.';
      else errBox.textContent = 'Location check timed out. Try again.';
      errBox.classList.remove('hidden');
    },
    { enableHighAccuracy: true, timeout: 12000, maximumAge: 0 }
  );
}

/* ======================== CATALOG & CONTROLS ======================== */
function populateCatalogControls() {
  const cat = state.catalog;
  if (!cat) return;

  const apps = [
    { code: 'TAXI', label: 'Taxi' },
    { code: 'AUTO', label: 'Auto' },
  ];
  $('#post-app-pills').innerHTML = apps
    .map(
      (a, i) =>
        `<button type="button" class="pill-btn ${i === 0 ? 'active' : ''}" data-val="${escapeHtml(a.code)}">${escapeHtml(a.label)}</button>`
    )
    .join('');
  $('#post-preferred-app').value = 'TAXI';

  $('#post-time-presets').innerHTML = (cat.bell_presets || [])
    .map((p) => `<button type="button" class="chip" data-time-preset="${escapeHtml(p.code)}">${escapeHtml(p.label)}</button>`)
    .join('');

  setPostRideTimeOffset(15, false);
}

function setPostRideTimeOffset(startOffsetMins, isSprint = false) {
  const start = new Date(Date.now() + startOffsetMins * 60000);
  $('#post-ride-time').value = toDatetimeLocalValue(start);
  $('#post-is-sprint').value = isSprint ? 'true' : 'false';
}

function applyBellPreset(presetCode) {
  const p = (state.catalog?.bell_presets || []).find((x) => x.code === presetCode);
  if (!p) return;
  if (p.kind === 'sprint') {
    setPostRideTimeOffset(0, true);
    return;
  }
  const d = new Date();
  if (p.next_day) d.setDate(d.getDate() + 1);
  d.setHours(p.hour ?? 16, p.minute ?? 30, 0, 0);
  if (!p.next_day && d.getTime() < Date.now() - 5 * 60000) d.setDate(d.getDate() + 1);
  $('#post-ride-time').value = toDatetimeLocalValue(d);
  $('#post-is-sprint').value = 'false';
}

/* ======================== TABS ======================== */
function switchTab(tabName, { syncCloud = true } = {}) {
  state.activeTab = tabName;
  $$('.tab-panel').forEach((p) => p.classList.toggle('hidden', p.id !== `tab-${tabName}`));
  $$('.nav-item').forEach((btn) => btn.classList.toggle('active', btn.dataset.tab === tabName));
  if (syncCloud && !state.demoMode && state.user && !state.offline) {
    state.user.last_active_tab = tabName;
    api.updateCloudState({ last_active_tab: tabName }).catch(() => {});
  }
  if (tabName === 'browse') { loadPulse(); loadPublicRides(); }
  else if (tabName === 'radar') loadMyRadar();
  else if (tabName === 'room') loadActiveRoom();
}

/* ======================== TAB 1: BROWSE ======================== */
async function loadPulse() {
  try {
    state.pulse = await svc().getPulse();
    renderPulse();
  } catch { /* ignore */ }
}

function renderPulse() {
  const banner = $('#pulse-banner');
  const footer = $('#impact-footer');
  const p = state.pulse;
  if (!p) { banner.classList.add('hidden'); return; }

  if (Array.isArray(p.hotspots) && p.hotspots.length > 0) {
    banner.classList.remove('hidden');
    banner.innerHTML =
      `<span class="meta-item">${icon('flame')} Busy now:</span>` +
      p.hotspots
        .map((h) => `<button type="button" class="pulse-chip" data-pulse-spot="${escapeHtml(h.spot_code)}">${escapeHtml(h.spot_short)}</button>`)
        .join('');
  } else {
    banner.classList.add('hidden');
  }

  const count = p.campus_impact?.rides_completed || 0;
  if (count > 0) {
    footer.classList.remove('hidden');
    footer.textContent = `${count} shared trip${count === 1 ? '' : 's'} coordinated from SSN Main Gate`;
  } else {
    footer.classList.add('hidden');
  }
}

async function loadPublicRides() {
  try {
    const data = await svc().getPublicRides({
      spot_code: state.browseFilters.spot_code,
      ride_id: state.browseFilters.ride_id,
    });
    state.publicRides = data.rides || [];
    renderPublicRides();
  } catch (err) {
    if (err.status === 401) showAuthGate(state.authConfig || {});
  }
}

function renderRideTags(r) {
  const tags = [];
  if (r.is_sprint_now) tags.push(`<span class="tag tag-accent">${icon('zap')} Now</span>`);
  const vehicleLabel = r.preferred_app === 'AUTO' ? 'Auto' : 'Taxi';
  tags.push(`<span class="tag">${icon('car')} ${escapeHtml(vehicleLabel)}</span>`);
  if (r.gender_pref === 'WOMEN_ONLY') tags.push(`<span class="tag tag-pink">${icon('shield')} Women-Only</span>`);
  if (r.party_size >= 2) tags.push(`<span class="tag">${icon('users')} ${r.party_size} together</span>`);
  return tags.join('');
}

function renderPublicRides() {
  const list = $('#browse-rides-list');
  const q = (state.browseFilters.search || '').trim().toLowerCase();
  const filtered = q
    ? state.publicRides.filter((r) => {
        const hay = `${r.spot_short || ''} ${r.spot_name || ''} ${r.note || ''} ${r.preferred_app_label || ''}`.toLowerCase();
        return hay.includes(q);
      })
    : state.publicRides;

  if (!filtered.length) {
    list.innerHTML = `
      <div class="card empty-card">
        <div class="empty-ico-wrap">${icon('compass', 'lg')}</div>
        <h3>${q ? 'No matching rides' : 'No open rides right now'}</h3>
        <p class="muted">${q ? 'Try a different destination or post your own ride.' : 'Post a ride leaving SSN Main Gate to find co-riders.'}</p>
        <div class="empty-actions">
          <button type="button" class="btn btn-primary btn-sm" data-jump-tab="post">+ Post Ride</button>
          ${q || state.browseFilters.ride_id || state.browseFilters.spot_code ? `<button type="button" class="btn btn-ghost btn-sm" id="btn-clear-filters">Show All</button>` : ''}
        </div>
      </div>`;
    return;
  }

  list.innerHTML = filtered
    .map((r) => {
      const full = r.seats_open <= 0 || r.status === 'FULL';
      const tags = renderRideTags(r);

      let actions = '';
      if (r.is_mine) {
        actions = `<button type="button" class="btn btn-ghost btn-sm" data-jump-tab="radar">Manage in My Rides</button>`;
      } else if (full) {
        actions = `
          <button type="button" class="btn btn-secondary btn-sm" data-action="waitlist" data-ride-id="${escapeHtml(r.id)}" data-on-waitlist="${r.on_waitlist ? 'true' : 'false'}">
            ${r.on_waitlist ? 'On Waitlist' : 'Waitlist'}
          </button>
          <button type="button" class="btn btn-primary btn-sm" data-action="start-second" data-ride-id="${escapeHtml(r.id)}">Start 2nd Group</button>`;
      } else {
        actions = `<button type="button" class="btn btn-primary btn-sm" data-action="open-request" data-ride-id="${escapeHtml(r.id)}" data-req-type="JOIN">Request Seat</button>`;
      }

      return `
        <article class="card ride-card">
          <div class="ride-top">
            <div>
              <div class="ride-title">${escapeHtml(r.spot_short || r.spot_name)}</div>
              <div class="ride-meta">
                <span class="meta-item">${icon('clock')} ${escapeHtml(formatWindow(r.window_start, r.window_end))}</span>
                <span class="meta-item">${icon('pin')} ${escapeHtml(r.pickup_label)}</span>
              </div>
            </div>
            <div class="ride-price ${full ? 'seat-full' : r.seats_open === 1 ? 'seat-low' : ''}">
              <strong>${full ? 'Full' : r.seats_open === 1 ? '1 left' : `${r.seats_open} open`}</strong>
              <span>of ${r.total_seats}</span>
            </div>
          </div>
          ${tags ? `<div class="ride-tags">${tags}</div>` : ''}
          ${r.note ? `<p class="ride-note">${escapeHtml(r.note)}</p>` : ''}
          <div class="ride-actions">${actions}</div>
        </article>`;
    })
    .join('');
}

/* ======================== TAB 2: POST ======================== */
function prefillSecondGroup(ride) {
  switchTab('post');
  $('#post-destination').value = ride.custom_spot_label || ride.spot_short || ride.spot_name || '';
  if (ride.window_start) $('#post-ride-time').value = toDatetimeLocalValue(new Date(ride.window_start));
  showToast(`Pre-filled 2nd group for ${ride.spot_short}`);
}

async function handleCreateRide(e) {
  e.preventDefault();
  const feedback = $('#post-feedback');
  feedback.classList.add('hidden');

  const destination = $('#post-destination').value.trim();
  if (destination.length < 2) {
    feedback.className = 'alert alert-danger';
    feedback.textContent = 'Enter a destination (at least 2 characters).';
    return;
  }

  const startDate = new Date($('#post-ride-time').value);
  if (Number.isNaN(startDate.getTime())) {
    feedback.className = 'alert alert-danger';
    feedback.textContent = 'Select a valid ride time.';
    return;
  }

  const partySize = Number($('#post-party-size').value) || 1;
  const totalSeats = Math.max(partySize + 1, Number($('#post-total-seats').value) || 4);
  const isSprint = $('#post-is-sprint').value === 'true';
  const endDate = new Date(startDate.getTime() + (isSprint ? 15 : 30) * 60000);

  const payload = {
    visibility: 'PUBLIC_BOARD',
    destination,
    vehicle_type: $('#post-preferred-app').value || 'TAXI',
    preferred_app: $('#post-preferred-app').value || 'TAXI',
    allow_enroute: false,
    party_size: partySize,
    total_seats: totalSeats,
    gender_pref: $('#post-women-only').checked ? 'WOMEN_ONLY' : 'ANY',
    luggage_size: 'SMALL',
    timing_flex: 'FLEXIBLE',
    is_sprint_now: isSprint,
    note: $('#post-note').value.trim() || null,
    ride_time: startDate.toISOString(),
    window_start: startDate.toISOString(),
    window_end: endDate.toISOString(),
  };

  const btn = $('#btn-submit-ride');
  btn.disabled = true;
  try {
    const res = await svc().createRide(payload);
    showToast(res.replaced_previous ? 'Updated your active ride.' : 'Ride posted!');
    $('#post-note').value = '';
    $('#post-women-only').checked = false;
    await Promise.all([loadMyRadar({ silent: true }), loadPublicRides(), loadPulse()]);
    switchTab('radar');
  } catch (err) {
    if (err.data?.code === 'GEOFENCE_REQUIRED') { showGeoGate(); return; }
    feedback.className = err.status === 429 ? 'alert alert-warn' : 'alert alert-danger';
    feedback.textContent = err.message;
  } finally {
    btn.disabled = false;
  }
}

/* ======================== TAB 3: MY RIDES ======================== */
async function loadMyRadar({ silent = false } = {}) {
  try {
    state.radar = await svc().getMyRadar();
    const signalCount =
      (state.radar.incoming_requests?.length || 0) +
      (state.radar.merge_suggestions?.length || 0);
    if (silent) maybeNotifyNewRadarSignal(signalCount);
    else state.lastSignalCount = signalCount;
    renderRadar();
  } catch (err) {
    if (err.status === 401) showAuthGate(state.authConfig || {});
  }
}

function renderRadar() {
  const { my_ride, merge_suggestions, incoming_requests, outgoing_requests, waitlist_rides } = state.radar;
  const badgeCount = (incoming_requests?.length || 0) + (merge_suggestions?.length || 0);
  const navBadge = $('#nav-radar-badge');
  navBadge.textContent = String(badgeCount);
  navBadge.classList.toggle('hidden', badgeCount === 0);

  const myWrap = $('#radar-my-ride');
  if (!my_ride) {
    myWrap.innerHTML = `
      <div class="card empty-card">
        <div class="empty-ico-wrap">${icon('car', 'lg')}</div>
        <h3>No active ride</h3>
        <p class="muted">Post a ride leaving SSN Main Gate to connect with fellow students.</p>
        <div class="empty-actions">
          <button type="button" class="btn btn-primary btn-sm" data-jump-tab="post">+ Post Ride</button>
        </div>
      </div>`;
  } else {
    const tags = renderRideTags(my_ride);
    myWrap.innerHTML = `
      <article class="card ride-card">
        <div class="ride-top">
          <div>
            <span class="tag tag-accent">${icon('globe')} Open Ride</span>
            <div class="ride-title mt-8">${escapeHtml(my_ride.spot_short || my_ride.spot_name)}</div>
            <div class="ride-meta">
              <span class="meta-item">${icon('clock')} ${escapeHtml(formatWindow(my_ride.window_start, my_ride.window_end))}</span>
              <span class="meta-item">${icon('pin')} ${escapeHtml(my_ride.pickup_label)}</span>
            </div>
          </div>
          <div class="ride-price">
            <strong>${my_ride.seats_taken}/${my_ride.total_seats}</strong>
            <span>${escapeHtml(formatTtl(my_ride.expires_at))}</span>
          </div>
        </div>
        ${tags ? `<div class="ride-tags">${tags}</div>` : ''}
        <div class="ride-actions">
          <button type="button" class="btn btn-secondary btn-sm" data-action="heartbeat" data-ride-id="${escapeHtml(my_ride.id)}">${icon('pulse')} Active</button>
          <button type="button" class="btn btn-ghost btn-sm" data-action="wa-bridge">${icon('share')} Share</button>
          <button type="button" class="btn btn-danger-ghost btn-sm" data-action="cancel-ride" data-ride-id="${escapeHtml(my_ride.id)}">Cancel</button>
        </div>
      </article>`;
  }

  $('#radar-incoming-wrap').classList.toggle('hidden', !incoming_requests?.length);
  $('#radar-incoming').innerHTML = (incoming_requests || [])
    .map(
      (req) => `
      <div class="card ride-card">
        <div class="ride-top">
          <div>
            <div class="ride-title">${escapeHtml(req.requester_alias)} <span class="campus-tag">${escapeHtml(req.requester_campus)}</span></div>
            <div class="ride-meta">Party of ${req.requester_party_size}${req.dm_count ? ` · ${req.dm_count} msg${req.dm_count === 1 ? '' : 's'}` : ''}</div>
          </div>
          ${req.requester_confirmed ? '<span class="tag tag-ok">Ready to join</span>' : '<span class="tag">In DM</span>'}
        </div>
        <div class="ride-actions">
          <button type="button" class="btn btn-primary btn-sm" data-action="open-dm" data-req-id="${escapeHtml(req.id)}">Open DM</button>
          <button type="button" class="btn btn-danger-ghost btn-sm" data-action="respond-req" data-req-id="${escapeHtml(req.id)}" data-decision="DECLINE">Decline</button>
        </div>
      </div>`
    )
    .join('');

  $('#radar-merges-wrap').classList.toggle('hidden', !merge_suggestions?.length);
  $('#radar-merges').innerHTML = (merge_suggestions || [])
    .map((m) => {
      const mp = m.merge_preview || {};
      return `
        <div class="card ride-card">
          <div class="ride-top">
            <div>
              <div class="ride-title">${escapeHtml(m.spot_short)} (${m.seats_taken} riders)</div>
              <div class="ride-meta">
                <span class="meta-item">${icon('clock')} ${escapeHtml(formatWindow(m.window_start, m.window_end))}</span>
              </div>
            </div>
            <div class="ride-price">
              <strong>${mp.combined_riders || '?'} total</strong>
              <span>in 1 cab</span>
            </div>
          </div>
          <div class="ride-actions">
            <button type="button" class="btn btn-primary btn-sm" data-action="quick-request" data-ride-id="${escapeHtml(m.id)}" data-req-type="GROUP_MERGE">Request Merge</button>
          </div>
        </div>`;
    })
    .join('');

  $('#radar-outgoing-wrap').classList.toggle('hidden', !outgoing_requests?.length);
  $('#radar-outgoing').innerHTML = (outgoing_requests || [])
    .map(
      (req) => `
      <div class="card ride-card">
        <div class="ride-top">
          <div>
            <div class="ride-title">${escapeHtml(req.target_ride?.spot_short || 'Ride')}</div>
            <div class="ride-meta">Host: ${escapeHtml(req.host_alias || 'Host')} · ${escapeHtml(formatTime(req.target_ride?.window_start))}${req.dm_count ? ` · ${req.dm_count} msg${req.dm_count === 1 ? '' : 's'}` : ''}</div>
          </div>
          ${req.host_confirmed ? '<span class="tag tag-ok">Host confirmed</span>' : '<span class="tag">In DM</span>'}
        </div>
        <div class="ride-actions">
          <button type="button" class="btn btn-primary btn-sm" data-action="open-dm" data-req-id="${escapeHtml(req.id)}">Open DM</button>
          <button type="button" class="btn btn-danger-ghost btn-sm" data-action="cancel-req" data-req-id="${escapeHtml(req.id)}">Cancel</button>
        </div>
      </div>`
    )
    .join('');

  $('#radar-waitlist-wrap').classList.toggle('hidden', !waitlist_rides?.length);
  $('#radar-waitlist').innerHTML = (waitlist_rides || [])
    .map(
      (r) => `
      <div class="card row-between">
        <div>
          <div class="ride-title">${escapeHtml(r.spot_short)}</div>
          <div class="ride-meta">${escapeHtml(formatWindow(r.window_start, r.window_end))}</div>
        </div>
        <button type="button" class="btn btn-ghost btn-sm" data-action="waitlist" data-ride-id="${escapeHtml(r.id)}" data-on-waitlist="true">Remove</button>
      </div>`
    )
    .join('');
}

/* ======================== TAB 4: RIDE ROOM ======================== */
async function loadActiveRoom() {
  try {
    const data = await svc().getActiveRoom();
    state.room = data.room || null;
    if (!state.demoMode) {
      try {
        if (state.room) localStorage.setItem(STORAGE_KEYS.ROOM, JSON.stringify(state.room));
        else localStorage.removeItem(STORAGE_KEYS.ROOM);
      } catch { /* ignore */ }
    }
    renderRoom();
    syncRoomSocket();
  } catch (err) {
    if (err.status === 401) showAuthGate(state.authConfig || {});
    else if (state.room) renderRoom();
  }
}

function syncRoomSocket() {
  if (state.demoMode) {
    disconnectRoomSocket();
    const pill = $('#ws-status-pill');
    if (pill) { pill.className = 'ws-pill live'; pill.textContent = '● Live'; }
    return;
  }
  if (!state.room || state.offline) { disconnectRoomSocket(); return; }
  if (state.roomSocket && state.roomSocket.roomId === state.room.id) return;
  disconnectRoomSocket();
  state.roomSocket = new RoomSocket(state.room.id, {
    onStatus: (status) => {
      const pill = $('#ws-status-pill');
      if (!pill) return;
      pill.className = `ws-pill ${status}`;
      pill.textContent =
        status === 'live'
          ? '● Live'
          : status === 'connecting'
          ? 'Connecting…'
          : status === 'reconnecting'
          ? 'Reconnecting…'
          : 'Offline';
    },
    onEvent: (evt) => handleRoomWsEvent(evt),
  });
  state.roomSocket.connect();
}

function disconnectRoomSocket() {
  if (state.roomSocket) { state.roomSocket.close(); state.roomSocket = null; }
}

function cacheCurrentRoom() {
  try { if (state.room) localStorage.setItem(STORAGE_KEYS.ROOM, JSON.stringify(state.room)); } catch { /* ignore */ }
}

function handleRoomWsEvent(evt) {
  if (!state.room) return;
  const { type, payload } = evt;
  if (type === 'chat_message' && payload) {
    if (!(state.room.messages || []).some((m) => m.id === payload.id)) {
      state.room.messages = [...(state.room.messages || []), payload];
      renderRoomChat();
      cacheCurrentRoom();
    }
  } else if (type === 'roll_call_updated' && payload) {
    const member = (state.room.members || []).find((m) => m.user_id === payload.user_id);
    if (member) {
      member.roll_call = payload.roll_call;
      member.delay_minutes = payload.delay_minutes || 0;
      renderRoomMembers();
      cacheCurrentRoom();
    } else loadActiveRoom();
  } else if (type === 'checkin_updated' && payload) {
    const member = (state.room.members || []).find((m) => m.user_id === payload.user_id);
    if (member) {
      member.checked_in = true;
      renderRoomCheckin();
      renderRoomMembers();
      cacheCurrentRoom();
    }
  } else if (type === 'cab_plate_updated' && payload) {
    state.room.cab_plate = payload.cab_plate;
    renderSafetyBox();
    cacheCurrentRoom();
    showToast(`Cab plate: ${payload.cab_plate}`);
  } else if (type === 'member_joined' || type === 'group_merged' || type === 'member_left') {
    loadActiveRoom();
  } else if (type === 'room_completed') {
    showToast('Trip started — group closed');
    state.room = null;
    localStorage.removeItem(STORAGE_KEYS.ROOM);
    disconnectRoomSocket();
    renderRoom();
    loadMyRadar({ silent: true });
    loadPulse();
  }
}

function renderRoomCheckin() {
  const r = state.room;
  const bar = $('#room-checkin-bar');
  if (!r) { bar.classList.add('hidden'); return; }
  const me = (r.members || []).find((m) => m.is_me);
  const startMs = new Date(r.window_start).getTime();
  const minsUntil = (startMs - Date.now()) / 60000;
  const checkinWindow = state.catalog?.limits?.checkin_window_minutes || 30;
  const showBar = !Number.isNaN(startMs) && minsUntil <= checkinWindow && me && !me.checked_in;
  bar.classList.toggle('hidden', !showBar);
}

function renderRoom() {
  const r = state.room;
  $('#nav-room-dot').classList.toggle('hidden', !r);
  $('#room-empty').classList.toggle('hidden', Boolean(r));
  $('#room-active').classList.toggle('hidden', !r);
  if (!r) return;

  const vfit = r.vehicle_fit || {};
  const appChip =
    r.preferred_app && r.preferred_app !== 'ANY'
      ? `<span class="tag tag-accent">${icon('car')} ${escapeHtml(r.preferred_app_label || r.preferred_app)}</span>`
      : '';
  $('#room-header-card').innerHTML = `
    <div class="ride-top">
      <div>
        <div class="ride-title">${escapeHtml(r.spot_short || r.spot_name)} ${appChip}</div>
        <div class="ride-meta">
          <span class="meta-item">${icon('pin')} ${escapeHtml(r.pickup_label)}</span>
          <span class="meta-item">${icon('clock')} ${escapeHtml(formatWindow(r.window_start, r.window_end))}</span>
        </div>
      </div>
      <div class="ride-price">
        <strong>${r.total_riders}/${r.total_seats}</strong>
        <span>${escapeHtml(vfit.vehicle || 'Sedan')}</span>
      </div>
    </div>`;

  const hsColor = r.handshake_color || '#ff6b4a';
  $('#handshake-swatch').style.background = hsColor;
  $('#handshake-code-preview').textContent = r.handshake_code || 'CAMPUS';
  $('#handshake-overlay').style.background = hsColor;
  $('#handshake-big-code').textContent = r.handshake_code || 'CAMPUS';

  renderRoomCheckin();
  renderRoomMembers();
  renderRoomChat();
  renderSafetyBox();
}

function renderRoomMembers() {
  const members = state.room?.members || [];
  const me = members.find((m) => m.is_me);
  $$('[data-rollcall]').forEach((btn) => btn.classList.toggle('active', me && me.roll_call === btn.dataset.rollcall));
  $('#btn-delay-20').classList.toggle('active', Boolean(me && me.roll_call === 'DELAYED'));

  const statusTag = (m) => {
    const checkBadge = m.checked_in ? `<span class="tag tag-ok">${icon('check')} In</span>` : '';
    if (m.roll_call === 'AT_PICKUP') return `${checkBadge}<span class="tag tag-ok">${icon('pin')} At Gate</span>`;
    if (m.roll_call === 'IN_CAB') return `${checkBadge}<span class="tag tag-ok">In Cab</span>`;
    if (m.roll_call === 'DELAYED') return `${checkBadge}<span class="tag tag-warn">${icon('clock')} +${m.delay_minutes || 20}m</span>`;
    return `${checkBadge}<span class="tag">Heading</span>`;
  };

  const spotShort = state.room?.spot_short || state.room?.spot_name || 'our trip';
  const contactButtons = (m) => {
    if (m.is_me || !m.phone_number) return '';
    const digits = String(m.phone_number).replace(/\D/g, '');
    const waText = `Hey ${m.alias}, we matched on RideSync for ${spotShort} from SSN Main Gate!`;
    return `
      <div class="member-contact-actions">
        <a href="tel:${escapeHtml(m.phone_number)}" class="btn btn-ghost btn-xs" title="Call ${escapeHtml(m.alias)}">
          ${icon('phone', 'xs')}<span>Call</span>
        </a>
        <a href="https://wa.me/${escapeHtml(digits)}?text=${encodeURIComponent(waText)}" target="_blank" rel="noopener noreferrer" class="btn btn-secondary btn-xs" title="WhatsApp ${escapeHtml(m.alias)}">
          ${icon('chat', 'xs')}<span>WhatsApp</span>
        </a>
      </div>`;
  };

  $('#room-members-list').innerHTML = members
    .map(
      (m) => `
      <div class="member-row">
        <div class="member-info">
          <div class="member-name-line">
            <strong>${escapeHtml(m.alias)}${m.is_me ? ' (You)' : ''}</strong>
            <span class="campus-tag">${escapeHtml(m.campus)}</span>
          </div>
          ${contactButtons(m)}
        </div>
        <div class="ride-tags">${statusTag(m)}</div>
      </div>`
    )
    .join('');
}

function renderRoomChat() {
  const box = $('#chat-messages');
  const msgs = state.room?.messages || [];
  if (!msgs.length) {
    box.innerHTML = `<div class="chat-msg system">Coordinate at SSN Main Gate here. Links &amp; phones are blocked.</div>`;
    return;
  }
  const myId = state.user?.id;
  box.innerHTML = msgs
    .map((m) => {
      if (m.is_system) return `<div class="chat-msg system">${escapeHtml(m.body)}</div>`;
      const isMine = myId && m.sender_id === myId;
      return `
        <div class="chat-msg ${isMine ? 'mine' : ''}">
          ${!isMine ? `<div class="chat-sender">${escapeHtml(m.sender_alias || 'Peer')}</div>` : ''}
          <div>${escapeHtml(m.body)}</div>
          <div class="chat-time">${escapeHtml(formatTime(m.created_at))}</div>
        </div>`;
    })
    .join('');
  box.scrollTop = box.scrollHeight;
}

function renderSafetyBox() {
  const r = state.room;
  if (!r) return;
  const input = $('#cab-plate-input');
  if (document.activeElement !== input) input.value = r.cab_plate || '';
  const summary = buildSafetySummary(r);
  $('#safety-summary-preview').textContent = summary;
  $('#btn-wa-safety').href = `https://wa.me/?text=${encodeURIComponent(summary)}`;
}

/* ======================== MODALS & PRE-JOIN DM ======================== */
function openModal(id) { $(`#${id}`).classList.remove('hidden'); }
function closeModal(id) {
  $(`#${id}`).classList.add('hidden');
  if (id === 'modal-dm') stopDmPolling();
}

function stopDmPolling() {
  if (state.activeDm.pollTimer) {
    clearInterval(state.activeDm.pollTimer);
    state.activeDm.pollTimer = null;
  }
}

function closeDmModal() {
  stopDmPolling();
  state.activeDm.reqId = null;
  state.activeDm.data = null;
  const el = $('#modal-dm');
  if (el) el.classList.add('hidden');
}

async function openDmModal(reqId) {
  state.activeDm.reqId = reqId;
  $('#dm-title').textContent = 'Loading DM…';
  $('#dm-confirm-status').textContent = 'Loading…';
  $('#dm-messages').innerHTML = '<div class="chat-msg system">Loading conversation…</div>';
  openModal('modal-dm');
  await refreshDm();
  stopDmPolling();
  state.activeDm.pollTimer = window.setInterval(() => {
    if (state.activeDm.reqId && !$('#modal-dm').classList.contains('hidden')) {
      refreshDm({ silent: true });
    }
  }, 3000);
}

async function refreshDm({ silent = false } = {}) {
  const reqId = state.activeDm.reqId;
  if (!reqId) return;
  try {
    const data = await svc().getRequestDm(reqId);
    state.activeDm.data = data;
    renderDm(data);
    if (data.request?.status === 'ACCEPTED' && data.room_id) {
      closeDmModal();
      showToast('Both confirmed! Welcome to your Ride Group.');
      await Promise.all([loadActiveRoom(), loadMyRadar({ silent: true }), loadPublicRides()]);
      switchTab('room');
    } else if (data.request?.status && data.request.status !== 'PENDING') {
      stopDmPolling();
    }
  } catch (err) {
    if (!silent) showToast(err.message, 'error');
  }
}

function renderDm(data) {
  const req = data.request || {};
  const otherAlias = data.my_role === 'HOST' ? req.requester_alias : req.host_alias;
  $('#dm-title').textContent = `DM with ${otherAlias || 'Rider'} · ${req.target_ride?.spot_short || ''}`;

  const isPending = req.status === 'PENDING';
  const myLabel = data.my_confirmed ? 'You: Confirmed ✓' : 'You: Not confirmed';
  const otherLabel = data.other_confirmed ? `${otherAlias}: Confirmed ✓` : `${otherAlias}: Waiting…`;
  $('#dm-confirm-status').textContent = isPending
    ? `${myLabel}  ·  ${otherLabel}`
    : `Closed (${req.status})`;

  const confirmBtn = $('#btn-dm-confirm');
  confirmBtn.disabled = Boolean(data.my_confirmed || !isPending);
  confirmBtn.textContent = !isPending
    ? 'Closed'
    : data.my_confirmed
    ? 'Confirmed ✓ (Waiting…)'
    : 'Confirm & Join';
  $('#btn-dm-decline').disabled = !isPending;
  $('#dm-input').disabled = !isPending;
  $$('[data-dm-quick]').forEach((c) => { c.disabled = !isPending; });

  const box = $('#dm-messages');
  const msgs = data.messages || [];
  if (!msgs.length) {
    box.innerHTML = `<div class="chat-msg system">Agree on pickup time &amp; fare split here. Both must tap Confirm &amp; Join.</div>`;
  } else {
    const myId = state.user?.id;
    box.innerHTML = msgs
      .map((m) => {
        if (m.is_system) return `<div class="chat-msg system">${escapeHtml(m.body)}</div>`;
        const isMine = myId && m.sender_id === myId;
        return `
          <div class="chat-msg ${isMine ? 'mine' : ''}">
            ${!isMine ? `<div class="chat-sender">${escapeHtml(m.sender_alias || 'Rider')}</div>` : ''}
            <div>${escapeHtml(m.body)}</div>
            <div class="chat-time">${escapeHtml(formatTime(m.created_at))}</div>
          </div>`;
      })
      .join('');
    box.scrollTop = box.scrollHeight;
  }
}

function openRequestModal(rideId, reqType = 'JOIN') {
  const ride = state.publicRides.find((r) => r.id === rideId);
  $('#req-ride-id').value = rideId;
  $('#req-type').value = reqType;
  $('#modal-req-subtitle').textContent = ride
    ? `${ride.spot_short} · ${formatWindow(ride.window_start, ride.window_end)}`
    : '';
  $('#req-party-size').value = '1';
  $('#req-luggage').value = 'SMALL';
  openModal('modal-request');
}

function openProfileModal() {
  $('#alias-input').value = state.user?.alias || '';
  $('#profile-phone-input').value = state.user?.phone_number || '';
  const exp = state.user?.geofence_expires_at;
  $('#profile-geo-status').textContent = exp
    ? `Campus verified until ${formatTime(exp)}`
    : 'Campus location not currently verified';
  openModal('modal-profile');
}

function openFlagModal() {
  const others = (state.room?.members || []).filter((m) => !m.is_me);
  if (!others.length) { showToast('No co-riders to flag', 'warn'); return; }
  $('#flag-target').innerHTML = others
    .map((m) => `<option value="${escapeHtml(m.user_id)}">${escapeHtml(m.alias)} (${escapeHtml(m.campus)})</option>`)
    .join('');
  openModal('modal-flag');
}

/* ======================== EVENTS ======================== */
function bindGlobalEvents() {
  // Theme toggle (Warm Stone Light <-> Matte Charcoal Dark)
  $('#btn-theme-toggle').addEventListener('click', () => {
    const isDark = document.documentElement.dataset.theme === 'dark';
    applyTheme(isDark ? 'light' : 'dark');
  });

  // Smart Step 1: Check Mobile Number -> New vs Returning
  $('#btn-check-phone').addEventListener('click', async () => {
    const errBox = $('#auth-error-banner');
    errBox.classList.add('hidden');

    const requireEmail = Boolean(state.authConfig?.require_snuc_email);
    const email = $('#login-email').value.trim();
    const rawPhone = $('#login-phone').value.trim();

    if ((requireEmail || email) && !SNUC_EMAIL_RE.test(email)) {
      errBox.textContent = 'Please enter your official SNUC college mail.';
      errBox.classList.remove('hidden');
      return;
    }
    let digits = rawPhone.replace(/[\s\-().+]/g, '');
    if (digits.startsWith('91') && digits.length === 12) digits = digits.slice(2);
    else if (digits.startsWith('0') && digits.length === 11) digits = digits.slice(1);
    if (!INDIAN_MOBILE_RE.test(digits)) {
      errBox.textContent = 'Enter a valid 10-digit Indian mobile number.';
      errBox.classList.remove('hidden');
      return;
    }

    const btn = $('#btn-check-phone');
    btn.disabled = true;
    try {
      const info = await api.checkPhone(rawPhone);
      state.loginState = {
        step: 'pin',
        phone: rawPhone,
        exists: Boolean(info.exists),
        needsPasscodeSetup: Boolean(info.needs_passcode_setup),
      };
      $('#login-phone-display').textContent = `+91 ${digits}`;
      $('#login-step-phone').classList.add('hidden');
      $('#login-step-pin').classList.remove('hidden');
      $('#login-alias-group').classList.toggle('hidden', !info.needs_passcode_setup);
      $('#login-pin-label').textContent = info.needs_passcode_setup
        ? 'Create 4-Digit Passcode'
        : 'Enter 4-Digit Passcode';
      $('#btn-snuc-login').textContent = info.needs_passcode_setup ? 'Create Account' : 'Sign In';
      $('#btn-open-forgot').classList.toggle('hidden', Boolean(info.needs_passcode_setup));
      $('#login-pin').required = true;
      $('#login-pin').focus();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  });

  $('#btn-change-phone').addEventListener('click', resetLoginFormToPhone);

  // Smart Step 2: Submit Mobile + 4-Digit Passcode
  $('#snuc-login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (state.loginState.step !== 'pin') {
      $('#btn-check-phone').click();
      return;
    }
    const errBox = $('#auth-error-banner');
    errBox.classList.add('hidden');

    const email = $('#login-email').value.trim();
    const rawPhone = $('#login-phone').value.trim();
    const alias = $('#login-alias').value.trim();
    const pin = $('#login-pin').value.trim();

    if (!PASSCODE_RE.test(pin)) {
      errBox.textContent = 'Passcode must be exactly 4 digits (0-9).';
      errBox.classList.remove('hidden');
      return;
    }

    const btn = $('#btn-snuc-login');
    btn.disabled = true;
    try {
      const res = await api.snucLogin(email, rawPhone, alias, pin);
      await handlePostAuth(res.user);
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  });

  // Forgot Passcode modal (Admin Reset Request + Instant User Self-Reset)
  $('#btn-open-forgot').addEventListener('click', () => {
    $('#forgot-phone-label').textContent = $('#login-phone-display').textContent || $('#login-phone').value.trim();
    $('#forgot-note').value = '';
    openModal('modal-forgot');
  });
  $('#btn-forgot-admin').addEventListener('click', async () => {
    try {
      const res = await api.forgotRequest($('#login-phone').value.trim(), $('#forgot-note').value.trim());
      closeModal('modal-forgot');
      showToast(res.already_pending ? 'Reset request already sent to Admin.' : 'Reset request sent to Admin!');
    } catch (err) { showToast(err.message, 'error'); }
  });
  $('#btn-forgot-self').addEventListener('click', async () => {
    if (!window.confirm('Reset your account data for this mobile number? Your old active rides & requests will be cleared so you can set a new 4-digit passcode.')) return;
    try {
      await api.forgotSelfReset($('#login-phone').value.trim());
      closeModal('modal-forgot');
      resetLoginFormToPhone();
      showToast('Account data reset — enter your number to set a new passcode.');
    } catch (err) { showToast(err.message, 'error'); }
  });

  // 2-User Zero-Cloud Sandbox Mode
  $('#btn-enter-demo').addEventListener('click', enterDemoMode);
  $('#btn-demo-switch').addEventListener('click', async () => {
    if (!state.demoMode) return;
    const nextUser = switchDemoUser();
    state.user = nextUser;
    updateDemoBanner(nextUser);
    renderUserHeader();
    await refreshAllData();
    showToast(`Switched to ${nextUser.alias}`);
  });
  $('#btn-demo-exit').addEventListener('click', () => {
    state.demoMode = false;
    state.room = null;
    showAuthGate(state.authConfig || {});
  });

  // Update phone number inside Profile modal
  $('#phone-update-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await svc().updatePhone($('#profile-phone-input').value.trim());
      state.user = res.user;
      showToast('Mobile number updated');
    } catch (err) { showToast(err.message, 'error'); }
  });

  // Geofence Gate events
  $('#btn-verify-location').addEventListener('click', requestBrowserLocationPing);
  $('#btn-dev-sim-geo').addEventListener('click', () => {
    const geo = state.authConfig?.geofence || {};
    submitGeofenceCoords(geo.campus_lat || 12.752, geo.campus_lng || 80.1973, 25);
  });
  $('#btn-geo-skip').addEventListener('click', () => enterApp(state.user));
  $('#btn-open-geo-gate').addEventListener('click', showGeoGate);
  $('#btn-geo-badge').addEventListener('click', showGeoGate);
  $('#btn-profile-reverify').addEventListener('click', () => { closeModal('modal-profile'); showGeoGate(); });
  $('#btn-geo-logout').addEventListener('click', async () => {
    try { await api.logout(); } catch { /* ignore */ }
    showAuthGate(state.authConfig || { dev_auth_enabled: true });
  });

  // Topbar Profile & Account actions
  $('#btn-profile').addEventListener('click', openProfileModal);
  $('#alias-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await svc().updateAlias($('#alias-input').value.trim());
      state.user = res.user;
      renderUserHeader();
      showToast('Alias updated');
    } catch (err) { showToast(err.message, 'error'); }
  });
  $('#btn-delete-account').addEventListener('click', async () => {
    if (!window.confirm('Delete your account, active rides, and ride groups permanently?')) return;
    try {
      await removePushSubscription();
      await svc().deleteMe();
      if (!state.demoMode) localStorage.removeItem(STORAGE_KEYS.ROOM);
      state.room = null;
      closeModal('modal-profile');
      showAuthGate(state.authConfig || { dev_auth_enabled: true });
      showToast('Account & data deleted');
    } catch (err) { showToast(err.message, 'error'); }
  });
  $('#btn-logout').addEventListener('click', async () => {
    try {
      await removePushSubscription();
      await svc().logout();
    } catch { /* ignore */ }
    if (!state.demoMode) localStorage.removeItem(STORAGE_KEYS.ROOM);
    state.room = null;
    closeModal('modal-profile');
    showAuthGate(state.authConfig || { dev_auth_enabled: true });
  });

  // Optional Browser Notification permission + Web Push subscription
  $('#btn-enable-notifs').addEventListener('click', async () => {
    if (!('Notification' in window)) return;
    const res = await Notification.requestPermission();
    updateNotifButton();
    if (res === 'granted') {
      const ok = await syncPushSubscription({ interactive: true });
      showToast(ok ? 'Background alerts enabled!' : 'Alerts enabled');
    }
  });

  // Nav & delegated jumps/modals
  $$('.nav-item').forEach((btn) => btn.addEventListener('click', () => switchTab(btn.dataset.tab)));
  document.addEventListener('click', (e) => {
    const jump = e.target.closest('[data-jump-tab]');
    if (jump) { switchTab(jump.dataset.jumpTab); return; }
    if (e.target.id === 'btn-clear-filters') {
      state.browseFilters.spot_code = '';
      state.browseFilters.ride_id = '';
      state.browseFilters.search = '';
      $('#browse-search').value = '';
      loadPublicRides();
      return;
    }
    const closeBtn = e.target.closest('[data-close-modal]');
    if (closeBtn) { closeModal(closeBtn.dataset.closeModal); return; }
    if (e.target.classList.contains('modal-backdrop') && e.target.id) closeModal(e.target.id);
  });

  // Tab 1 Search & Pulse
  $('#browse-search').addEventListener('input', (e) => {
    state.browseFilters.search = e.target.value;
    renderPublicRides();
  });
  $('#pulse-banner').addEventListener('click', (e) => {
    const chip = e.target.closest('[data-pulse-spot]');
    if (!chip) return;
    state.browseFilters.search = chip.textContent.trim();
    $('#browse-search').value = state.browseFilters.search;
    renderPublicRides();
  });

  // Delegated ride/request actions
  document.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-action]');
    if (!btn) return;
    const { action, rideId, reqId, reqType, decision, onWaitlist } = btn.dataset;
    try {
      if (action === 'open-request') openRequestModal(rideId, reqType || 'JOIN');
      else if (action === 'open-dm') await openDmModal(reqId);
      else if (action === 'start-second') {
        const ride = state.publicRides.find((r) => r.id === rideId);
        if (ride) prefillSecondGroup(ride);
      } else if (action === 'waitlist') {
        if (onWaitlist === 'true') await svc().leaveWaitlist(rideId);
        else await svc().joinWaitlist(rideId);
        await Promise.all([loadPublicRides(), loadMyRadar({ silent: true })]);
      } else if (action === 'heartbeat') {
        await svc().heartbeatRide(rideId);
        showToast('Still active');
        await loadMyRadar({ silent: true });
      } else if (action === 'wa-bridge' && state.radar.my_ride) {
        await copyText(buildWhatsAppBridge(state.radar.my_ride), 'Share link copied');
      } else if (action === 'cancel-ride') {
        const res = await svc().deleteRide(rideId);
        showToast(res.message || 'Cancelled');
        await Promise.all([loadMyRadar({ silent: true }), loadPublicRides(), loadActiveRoom()]);
      } else if (action === 'quick-request') {
        await svc().requestRide(rideId, {
          request_type: reqType || 'BEACON_PING',
          party_size: state.radar.my_ride?.party_size || 1,
          luggage_size: state.radar.my_ride?.luggage_size || 'SMALL',
        });
        showToast('Request sent');
        await loadMyRadar({ silent: true });
      } else if (action === 'respond-req') {
        const res = await svc().respondRequest(reqId, decision);
        await Promise.all([loadMyRadar({ silent: true }), loadActiveRoom(), loadPublicRides()]);
        if (decision === 'ACCEPT' && res.room_id) switchTab('room');
      } else if (action === 'cancel-req') {
        await svc().cancelRequest(reqId);
        await loadMyRadar({ silent: true });
      }
    } catch (err) {
      if (err.data?.code === 'GEOFENCE_REQUIRED') { showGeoGate(); return; }
      showToast(err.message, err.status === 429 ? 'warn' : 'error');
    }
  });

  // Request modal submit -> starts Pre-Join DM with Host immediately!
  $('#request-seat-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await svc().requestRide($('#req-ride-id').value, {
        request_type: $('#req-type').value || 'JOIN',
        party_size: Number($('#req-party-size').value) || 1,
        luggage_size: $('#req-luggage').value || 'SMALL',
      });
      closeModal('modal-request');
      await loadMyRadar({ silent: true });
      if (res.request?.id) {
        await openDmModal(res.request.id);
      } else {
        showToast('DM started with host');
      }
    } catch (err) {
      if (err.data?.code === 'GEOFENCE_REQUIRED') { closeModal('modal-request'); showGeoGate(); return; }
      showToast(err.message, err.status === 429 ? 'warn' : 'error');
    }
  });

  // Pre-Join DM controls
  const sendDmText = async (text) => {
    const reqId = state.activeDm.reqId;
    if (!reqId || !text.trim()) return;
    try {
      await svc().postRequestDm(reqId, text.trim());
      await refreshDm();
    } catch (err) { showToast(err.message, err.status === 400 || err.status === 429 ? 'warn' : 'error'); }
  };
  $('#dm-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = $('#dm-input');
    const txt = input.value.trim();
    if (!txt) return;
    input.value = '';
    await sendDmText(txt);
  });
  $$('[data-dm-quick]').forEach((chip) => chip.addEventListener('click', () => sendDmText(chip.dataset.dmQuick)));

  $('#btn-dm-confirm').addEventListener('click', async () => {
    const reqId = state.activeDm.reqId;
    if (!reqId) return;
    try {
      const res = await svc().confirmRequest(reqId);
      if (res.status === 'ACCEPTED' && res.room_id) {
        closeDmModal();
        showToast('Both confirmed! Ride Group unlocked.');
        await Promise.all([loadActiveRoom(), loadMyRadar({ silent: true }), loadPublicRides()]);
        switchTab('room');
      } else {
        showToast('Confirmed! Waiting for the other rider to confirm.');
        await refreshDm();
        await loadMyRadar({ silent: true });
      }
    } catch (err) { showToast(err.message, 'error'); }
  });

  $('#btn-dm-decline').addEventListener('click', async () => {
    const reqId = state.activeDm.reqId;
    const role = state.activeDm.data?.my_role;
    if (!reqId) return;
    try {
      if (role === 'HOST') await svc().respondRequest(reqId, 'DECLINE');
      else await svc().cancelRequest(reqId);
      closeDmModal();
      showToast(role === 'HOST' ? 'Request declined' : 'Request cancelled');
      await loadMyRadar({ silent: true });
    } catch (err) { showToast(err.message, 'error'); }
  });

  // Tab 2 controls
  $('#post-ride-time').addEventListener('change', () => {
    $('#post-is-sprint').value = 'false';
    $$('[data-time-preset]').forEach((c) => c.classList.remove('active'));
  });
  $('#post-time-presets').addEventListener('click', (e) => {
    const chip = e.target.closest('[data-time-preset]');
    if (!chip) return;
    applyBellPreset(chip.dataset.timePreset);
    $$('[data-time-preset]').forEach((c) => c.classList.toggle('active', c === chip));
  });
  $$('[data-radio-group]').forEach((group) => {
    const hiddenId = {
      party_size: 'post-party-size',
      preferred_app: 'post-preferred-app',
      timing_flex: 'post-timing-flex',
      luggage_size: 'post-luggage-size',
    }[group.dataset.radioGroup];
    group.addEventListener('click', (e) => {
      const btn = e.target.closest('.pill-btn');
      if (!btn) return;
      group.querySelectorAll('.pill-btn').forEach((b) => b.classList.toggle('active', b === btn));
      if (hiddenId) $(`#${hiddenId}`).value = btn.dataset.val;
    });
  });
  $('#post-ride-form').addEventListener('submit', handleCreateRide);
  $('#btn-refresh-radar').addEventListener('click', () => loadMyRadar());

  // Tab 4 controls
  $('#btn-open-handshake').addEventListener('click', () => $('#handshake-overlay').classList.remove('hidden'));
  $('#btn-close-handshake').addEventListener('click', () => $('#handshake-overlay').classList.add('hidden'));
  $('#handshake-overlay').addEventListener('click', (e) => {
    if (e.target === e.currentTarget) $('#handshake-overlay').classList.add('hidden');
  });

  $('#btn-room-checkin').addEventListener('click', async () => {
    if (!state.room) return;
    try {
      await svc().checkInRoom(state.room.id);
      const me = (state.room.members || []).find((m) => m.is_me);
      if (me) me.checked_in = true;
      renderRoomCheckin();
      renderRoomMembers();
      showToast('Confirmed: Still going!');
    } catch (err) { showToast(err.message, 'error'); }
  });

  $$('[data-rollcall]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!state.room) return;
      try {
        await svc().updateRollCall(state.room.id, btn.dataset.rollcall, 0);
        if (state.demoMode) await loadActiveRoom();
      } catch (err) { showToast(err.message, 'error'); }
    });
  });
  $('#btn-delay-20').addEventListener('click', async () => {
    if (!state.room) return;
    try {
      await svc().updateRollCall(state.room.id, 'DELAYED', 20);
      if (state.demoMode) await loadActiveRoom();
    } catch (err) { showToast(err.message, 'error'); }
  });

  const sendChatText = async (text) => {
    if (!state.room || !text.trim()) return;
    try {
      const res = await svc().sendRoomMessage(state.room.id, text.trim());
      if (res.message && !(state.room.messages || []).some((m) => m.id === res.message.id)) {
        state.room.messages = [...(state.room.messages || []), res.message];
        renderRoomChat();
        if (!state.demoMode) cacheCurrentRoom();
      }
    } catch (err) {
      showToast(err.message, err.status === 400 || err.status === 429 ? 'warn' : 'error');
    }
  };
  $('#chat-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = $('#chat-input');
    const txt = input.value.trim();
    if (!txt) return;
    input.value = '';
    await sendChatText(txt);
  });
  $$('[data-qmsg]').forEach((chip) => chip.addEventListener('click', () => sendChatText(chip.dataset.qmsg)));

  // Safety & Closeout
  $('#cab-plate-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!state.room) return;
    try {
      const res = await svc().updateCabPlate(state.room.id, $('#cab-plate-input').value.trim());
      state.room.cab_plate = res?.cab_plate ?? $('#cab-plate-input').value.trim();
      renderSafetyBox();
      if (!state.demoMode) cacheCurrentRoom();
      showToast('Saved');
    } catch (err) { showToast(err.message, 'error'); }
  });
  $('#btn-copy-safety').addEventListener('click', () => {
    if (state.room) copyText(buildSafetySummary(state.room), 'Summary copied');
  });
  $('#btn-complete-room').addEventListener('click', async () => {
    if (!state.room) return;
    try {
      await svc().completeRoom(state.room.id);
      showToast('Trip completed');
      state.room = null;
      if (!state.demoMode) localStorage.removeItem(STORAGE_KEYS.ROOM);
      disconnectRoomSocket();
      renderRoom();
      await Promise.all([loadMyRadar({ silent: true }), loadPulse()]);
    } catch (err) { showToast(err.message, 'error'); }
  });
  $('#btn-leave-room').addEventListener('click', async () => {
    if (!state.room) return;
    try {
      await svc().leaveRoom(state.room.id);
      state.room = null;
      if (!state.demoMode) localStorage.removeItem(STORAGE_KEYS.ROOM);
      disconnectRoomSocket();
      renderRoom();
      await Promise.all([loadMyRadar({ silent: true }), loadPublicRides()]);
    } catch (err) { showToast(err.message, 'error'); }
  });
  $('#btn-open-flag').addEventListener('click', openFlagModal);
  $('#flag-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!state.room) return;
    try {
      const res = await svc().flagCoRider(state.room.id, $('#flag-target').value, $('#flag-reason').value);
      closeModal('modal-flag');
      showToast(res.message || 'Flagged');
    } catch (err) { showToast(err.message, 'error'); }
  });
}

bootstrap();
