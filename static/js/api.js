/**
 * RideSync (SSN / SNUC) — REST & WebSocket API Client
 * Zero external dependencies.
 */

export class ApiError extends Error {
  constructor(status, message, data = null) {
    super(message || `Request failed (${status})`);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }
}

async function request(path, options = {}) {
  const { method = 'GET', body, params } = options;
  let url = path;
  if (params) {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null && v !== '') {
        qs.set(k, String(v));
      }
    }
    const queryStr = qs.toString();
    if (queryStr) url += `?${queryStr}`;
  }

  const fetchOpts = {
    method,
    credentials: 'same-origin',
    headers: { Accept: 'application/json' },
  };
  if (body !== undefined) {
    fetchOpts.headers['Content-Type'] = 'application/json';
    fetchOpts.body = JSON.stringify(body);
  }

  let res;
  try {
    res = await fetch(url, fetchOpts);
  } catch {
    throw new ApiError(0, 'Network unavailable — offline mode');
  }

  let data = null;
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    try {
      data = await res.json();
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    const msg = (data && (data.error || data.detail)) || `Request failed (${res.status})`;
    throw new ApiError(res.status, msg, data);
  }
  return data;
}

export const api = {
  // 1. Auth, Passcode, Geofence & Cloud State
  getAuthConfig: () => request('/api/auth/config'),
  checkPhone: (phone) =>
    request('/api/auth/check-phone', { method: 'POST', body: { phone } }),
  snucLogin: (email, phone, alias, passcode) =>
    request('/api/auth/login', {
      method: 'POST',
      body: {
        ...(email ? { email } : {}),
        phone,
        ...(alias ? { alias } : {}),
        ...(passcode ? { passcode } : {}),
      },
    }),
  forgotRequest: (phone, note = '') =>
    request('/api/auth/forgot-request', { method: 'POST', body: { phone, note } }),
  forgotSelfReset: (phone) =>
    request('/api/auth/forgot-reset', { method: 'POST', body: { phone } }),
  devLogin: (email, alias) =>
    request('/api/auth/dev-login', {
      method: 'POST',
      body: alias ? { email, alias } : { email },
    }),
  verifyLocation: (lat, lng, accuracy = null) =>
    request('/api/auth/verify-location', {
      method: 'POST',
      body: accuracy === null ? { lat, lng } : { lat, lng, accuracy },
    }),
  logout: () => request('/api/auth/logout', { method: 'POST' }),
  getMe: () => request('/api/me'),
  deleteMe: () => request('/api/me', { method: 'DELETE' }),
  updateAlias: (alias) => request('/api/me/alias', { method: 'PATCH', body: { alias } }),
  updatePhone: (phone) => request('/api/me/phone', { method: 'PATCH', body: { phone } }),
  updateCloudState: (payload) => request('/api/me/state', { method: 'PATCH', body: payload }),
  getMyActivity: (limit = 25) => request('/api/me/activity', { params: { limit } }),
  getDataAudit: () => request('/api/me/data-audit'),

  // Web Push (VAPID)
  getPushPublicKey: () => request('/api/push/public-key'),
  subscribePush: (subscription) =>
    request('/api/push/subscribe', { method: 'POST', body: subscription }),
  unsubscribePush: (endpoint) =>
    request('/api/push/subscribe', { method: 'DELETE', body: { endpoint } }),

  // 2. Catalog & Pulse
  getCatalog: () => request('/api/catalog'),
  getPulse: () => request('/api/pulse'),

  // 3. Rides & Dual Visibility (Leaving SSN Main Gate)
  getPublicRides: (filters = {}) =>
    request('/api/rides/public', {
      params: {
        spot_code: filters.spot_code || '',
        ride_id: filters.ride_id || '',
        quick_hop: filters.quick_hop ? 'true' : '',
        women_only: filters.women_only ? 'true' : '',
      },
    }),
  createRide: (payload) => request('/api/rides', { method: 'POST', body: payload }),
  getMyRadar: () => request('/api/rides/mine'),
  heartbeatRide: (rideId) => request(`/api/rides/${encodeURIComponent(rideId)}/heartbeat`, { method: 'POST' }),
  deleteRide: (rideId) => request(`/api/rides/${encodeURIComponent(rideId)}`, { method: 'DELETE' }),

  // 4. Requests, Pre-Join DM, Mutual Confirm & Waitlist
  requestRide: (rideId, payload = {}) =>
    request(`/api/rides/${encodeURIComponent(rideId)}/request`, { method: 'POST', body: payload }),
  getRequestDm: (reqId) =>
    request(`/api/requests/${encodeURIComponent(reqId)}/dm`),
  postRequestDm: (reqId, body) =>
    request(`/api/requests/${encodeURIComponent(reqId)}/dm`, { method: 'POST', body: { body } }),
  confirmRequest: (reqId) =>
    request(`/api/requests/${encodeURIComponent(reqId)}/confirm`, { method: 'POST' }),
  respondRequest: (reqId, action) =>
    request(`/api/requests/${encodeURIComponent(reqId)}/respond`, { method: 'POST', body: { action } }),
  cancelRequest: (reqId) =>
    request(`/api/requests/${encodeURIComponent(reqId)}`, { method: 'DELETE' }),
  joinWaitlist: (rideId) =>
    request(`/api/rides/${encodeURIComponent(rideId)}/waitlist`, { method: 'POST' }),
  leaveWaitlist: (rideId) =>
    request(`/api/rides/${encodeURIComponent(rideId)}/waitlist`, { method: 'DELETE' }),

  // 5. Active Ride Room
  getActiveRoom: () => request('/api/rooms/active'),
  sendRoomMessage: (roomId, body) =>
    request(`/api/rooms/${encodeURIComponent(roomId)}/messages`, { method: 'POST', body: { body } }),
  updateRollCall: (roomId, roll_call, delay_minutes = 0) =>
    request(`/api/rooms/${encodeURIComponent(roomId)}/roll-call`, {
      method: 'PATCH',
      body: { roll_call, delay_minutes },
    }),
  checkInRoom: (roomId) =>
    request(`/api/rooms/${encodeURIComponent(roomId)}/check-in`, { method: 'POST' }),
  updateCabPlate: (roomId, cab_plate) =>
    request(`/api/rooms/${encodeURIComponent(roomId)}/cab-plate`, {
      method: 'PATCH',
      body: { cab_plate },
    }),
  completeRoom: (roomId) =>
    request(`/api/rooms/${encodeURIComponent(roomId)}/complete`, { method: 'POST' }),
  leaveRoom: (roomId) =>
    request(`/api/rooms/${encodeURIComponent(roomId)}/leave`, { method: 'POST' }),
  flagCoRider: (roomId, target_user_id, reason = '') =>
    request(`/api/rooms/${encodeURIComponent(roomId)}/flag`, {
      method: 'POST',
      body: { target_user_id, reason },
    }),
};

/**
 * Resilient WebSocket connection for WS /ws/rooms/{room_id}
 */
export class RoomSocket {
  constructor(roomId, { onEvent, onStatus }) {
    this.roomId = roomId;
    this.onEvent = onEvent;
    this.onStatus = onStatus;
    this.ws = null;
    this.closedManually = false;
    this.retryCount = 0;
    this.retryTimer = null;
    this.pingTimer = null;
  }

  connect() {
    if (this.closedManually) return;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = `${proto}//${window.location.host}/ws/rooms/${encodeURIComponent(this.roomId)}`;
    this.onStatus?.('connecting');

    try {
      this.ws = new WebSocket(url);
    } catch {
      this._scheduleReconnect();
      return;
    }

    this.ws.onopen = () => {
      this.retryCount = 0;
      this.onStatus?.('live');
      this._startPing();
    };

    this.ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg && msg.type && msg.type !== 'pong') {
          this.onEvent?.(msg);
        }
      } catch {
        // Ignore malformed frame
      }
    };

    this.ws.onclose = (evt) => {
      this._stopPing();
      if (evt.code === 4401 || evt.code === 4403) {
        this.closedManually = true;
        this.onStatus?.('closed');
        return;
      }
      if (!this.closedManually) {
        this.onStatus?.('reconnecting');
        this._scheduleReconnect();
      }
    };

    this.ws.onerror = () => {};
  }

  _startPing() {
    this._stopPing();
    this.pingTimer = window.setInterval(() => {
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        this.ws.send(JSON.stringify({ type: 'ping' }));
      }
    }, 25000);
  }

  _stopPing() {
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
  }

  _scheduleReconnect() {
    if (this.closedManually) return;
    const delay = Math.min(15000, 1200 * Math.pow(1.6, this.retryCount));
    this.retryCount += 1;
    this.retryTimer = window.setTimeout(() => this.connect(), delay);
  }

  close() {
    this.closedManually = true;
    this._stopPing();
    if (this.retryTimer) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
    if (this.ws) {
      try {
        this.ws.close(1000, 'client_closed');
      } catch {
        // ignore
      }
      this.ws = null;
    }
    this.onStatus?.('closed');
  }
}
