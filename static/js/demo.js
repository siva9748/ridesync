/**
 * RideSync — Isolated 2-User Demo Mode Sandbox (100% In-Memory)
 * Zero network calls, zero writes to EC2 SQLite.
 * Lets anyone test Open Rides, Post, Request Seat, Accept, and Ride Room
 * (Handshake, Call/WhatsApp, Roll-Call, Chat, Check-In) by switching between Rider A & Rider B.
 */

let store = null;

function nowIso(offsetMins = 0) {
  return new Date(Date.now() + offsetMins * 60000).toISOString();
}

function makeId(prefix) {
  return `${prefix}_demo_${Math.random().toString(36).slice(2, 8)}`;
}

export function initDemoSandbox() {
  const userA = {
    id: 'demo_user_a',
    campus: 'SNUC',
    alias: 'User A',
    phone_number: '+919876500001',
    current_status: 'PUBLIC_RIDE_ACTIVE',
    last_active_tab: 'browse',
    completed_rides: 4,
    spam_strikes: 0,
    geofence_verified: true,
    geofence_expires_at: nowIso(720),
  };
  const userB = {
    id: 'demo_user_b',
    campus: 'SNUC',
    alias: 'User B',
    phone_number: '+919876500002',
    current_status: 'IDLE',
    last_active_tab: 'browse',
    completed_rides: 2,
    spam_strikes: 0,
    geofence_verified: true,
    geofence_expires_at: nowIso(720),
  };

  const sampleRide = {
    id: 'rid_demo_seed',
    creator_id: userA.id,
    visibility: 'PUBLIC_BOARD',
    spot_code: 'CUSTOM:airport-maa',
    spot_name: 'Airport (MAA)',
    spot_short: 'Airport (MAA)',
    pickup_zone: 'SSN_MAIN_GATE',
    pickup_label: 'SSN Main Gate',
    preferred_app: 'TAXI',
    preferred_app_label: 'Taxi',
    party_size: 1,
    total_seats: 4,
    seats_taken: 1,
    gender_pref: 'ANY',
    is_sprint_now: false,
    note: 'Terminal 1 — sharing an Uber/Ola cab from Main Gate.',
    window_start: nowIso(25),
    window_end: nowIso(55),
    status: 'ACTIVE',
    room_id: null,
    expires_at: nowIso(120),
  };

  store = {
    activeUserId: userB.id, // Start as Rider B so you immediately see Rider A's Open Ride!
    users: { [userA.id]: userA, [userB.id]: userB },
    rides: [sampleRide],
    requests: [],
    dmMessages: {},
    waitlist: [],
    room: null,
    completedCount: 12,
  };
  return getDemoUser();
}

export function getDemoUser() {
  if (!store) initDemoSandbox();
  return { ...store.users[store.activeUserId] };
}

export function switchDemoUser() {
  if (!store) initDemoSandbox();
  store.activeUserId = store.activeUserId === 'demo_user_a' ? 'demo_user_b' : 'demo_user_a';
  return getDemoUser();
}

function enrichRide(r, viewerId) {
  const seatsOpen = Math.max(0, r.total_seats - r.seats_taken);
  return {
    ...r,
    seats_open: seatsOpen,
    is_mine: r.creator_id === viewerId,
    on_waitlist: store.waitlist.some((w) => w.ride_id === r.id && w.user_id === viewerId),
  };
}

export const demoApi = {
  getPulse: async () => ({
    k_threshold: 3,
    hotspots: [],
    campus_impact: { rides_completed: store.completedCount },
  }),

  getPublicRides: async (filters = {}) => {
    const uid = store.activeUserId;
    let rides = store.rides.filter((r) => r.status === 'ACTIVE' || r.status === 'FULL');
    if (filters.women_only) rides = rides.filter((r) => r.gender_pref === 'WOMEN_ONLY');
    return { rides: rides.map((r) => enrichRide(r, uid)), custom_spots: [] };
  },

  createRide: async (payload) => {
    const uid = store.activeUserId;
    const replaced = store.rides.some((r) => r.creator_id === uid && (r.status === 'ACTIVE' || r.status === 'FULL'));
    store.rides.forEach((r) => {
      if (r.creator_id === uid && (r.status === 'ACTIVE' || r.status === 'FULL')) r.status = 'CANCELLED';
    });
    const dest = (payload.destination || payload.custom_destination || 'Chennai').trim();
    const pref = (payload.vehicle_type || payload.preferred_app || 'TAXI').toUpperCase();
    const ride = {
      id: makeId('rid'),
      creator_id: uid,
      visibility: 'PUBLIC_BOARD',
      spot_code: `CUSTOM:${dest.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
      spot_name: dest,
      spot_short: dest,
      pickup_zone: 'SSN_MAIN_GATE',
      pickup_label: 'SSN Main Gate',
      preferred_app: pref,
      preferred_app_label: pref === 'AUTO' ? 'Auto' : 'Taxi',
      party_size: Number(payload.party_size) || 1,
      total_seats: Number(payload.total_seats) || 4,
      seats_taken: Number(payload.party_size) || 1,
      gender_pref: payload.gender_pref === 'WOMEN_ONLY' ? 'WOMEN_ONLY' : 'ANY',
      is_sprint_now: Boolean(payload.is_sprint_now),
      note: (payload.note || '').trim(),
      window_start: payload.ride_time || payload.window_start || nowIso(15),
      window_end: payload.window_end || nowIso(45),
      status: 'ACTIVE',
      room_id: null,
      expires_at: nowIso(180),
    };
    store.rides.unshift(ride);
    return { ride: enrichRide(ride, uid), replaced_previous: replaced };
  },

  getMyRadar: async () => {
    const uid = store.activeUserId;
    const myRide = store.rides.find((r) => r.creator_id === uid && (r.status === 'ACTIVE' || r.status === 'FULL')) || null;
    const incoming = store.requests.filter((req) => {
      const r = store.rides.find((x) => x.id === req.ride_id);
      return req.status === 'PENDING' && r && r.creator_id === uid;
    });
    const outgoing = store.requests.filter((req) => req.status === 'PENDING' && req.requester_id === uid);
    const wlRides = store.waitlist
      .filter((w) => w.user_id === uid)
      .map((w) => store.rides.find((r) => r.id === w.ride_id))
      .filter(Boolean)
      .map((r) => enrichRide(r, uid));

    return {
      my_ride: myRide ? enrichRide(myRide, uid) : null,
      radar_matches: [],
      merge_suggestions: [],
      incoming_requests: incoming,
      outgoing_requests: outgoing,
      waitlist_rides: wlRides,
    };
  },

  heartbeatRide: async () => ({ ok: true, last_heartbeat_at: nowIso(0) }),

  deleteRide: async (rideId) => {
    const r = store.rides.find((x) => x.id === rideId);
    if (r) {
      r.status = 'CANCELLED';
      store.requests.forEach((q) => {
        if (q.ride_id === rideId && q.status === 'PENDING') q.status = 'CANCELLED';
      });
      if (store.room && store.room.primary_ride_id === rideId) {
        store.room.status = 'CLOSED';
      }
    }
    return { ok: true, graceful: true, message: 'Ride cancelled.' };
  },

  requestRide: async (rideId, payload = {}) => {
    const uid = store.activeUserId;
    const u = store.users[uid];
    const ride = store.rides.find((r) => r.id === rideId);
    if (!ride) throw new Error('Ride not found.');
    if (store.requests.some((q) => q.ride_id === rideId && q.requester_id === uid && q.status === 'PENDING')) {
      throw new Error('Request already pending.');
    }
    const req = {
      id: makeId('req'),
      ride_id: rideId,
      host_id: ride.creator_id,
      host_alias: store.users[ride.creator_id]?.alias || 'Host',
      requester_id: uid,
      requester_alias: u.alias,
      requester_campus: u.campus,
      requester_party_size: Number(payload.party_size) || 1,
      requester_luggage: payload.luggage_size || 'SMALL',
      request_type: payload.request_type || 'JOIN',
      host_confirmed: false,
      requester_confirmed: false,
      dm_count: 0,
      status: 'PENDING',
      created_at: nowIso(0),
      target_ride: {
        id: ride.id,
        spot_short: ride.spot_short,
        window_start: ride.window_start,
      },
    };
    store.requests.push(req);
    store.dmMessages[req.id] = [];
    return { request: req };
  },

  getRequestDm: async (reqId) => {
    const uid = store.activeUserId;
    const req = store.requests.find((q) => q.id === reqId);
    if (!req) throw new Error('Request not found.');
    const myRole = uid === req.host_id ? 'HOST' : 'REQUESTER';
    return {
      request: { ...req, dm_count: (store.dmMessages[reqId] || []).length },
      my_role: myRole,
      my_confirmed: myRole === 'HOST' ? req.host_confirmed : req.requester_confirmed,
      other_confirmed: myRole === 'HOST' ? req.requester_confirmed : req.host_confirmed,
      room_id: req.status === 'ACCEPTED' && store.room ? store.room.id : null,
      messages: [...(store.dmMessages[reqId] || [])],
    };
  },

  postRequestDm: async (reqId, body) => {
    const u = store.users[store.activeUserId];
    const msg = {
      id: makeId('dm'),
      request_id: reqId,
      sender_id: u.id,
      sender_alias: u.alias,
      body,
      is_system: false,
      created_at: nowIso(0),
    };
    if (!store.dmMessages[reqId]) store.dmMessages[reqId] = [];
    store.dmMessages[reqId].push(msg);
    const req = store.requests.find((q) => q.id === reqId);
    if (req) req.dm_count = store.dmMessages[reqId].length;
    return { message: msg };
  },

  confirmRequest: async (reqId) => {
    const uid = store.activeUserId;
    const u = store.users[uid];
    const req = store.requests.find((q) => q.id === reqId);
    if (!req) throw new Error('Request not found.');
    const isHost = uid === req.host_id;
    if (isHost) req.host_confirmed = true;
    else req.requester_confirmed = true;
    if (!store.dmMessages[reqId]) store.dmMessages[reqId] = [];
    store.dmMessages[reqId].push({
      id: makeId('dm'),
      request_id: reqId,
      sender_id: u.id,
      sender_alias: u.alias,
      body: `${u.alias} confirmed to join the ride.`,
      is_system: true,
      created_at: nowIso(0),
    });
    if (req.host_confirmed && req.requester_confirmed) {
      return demoApi.respondRequest(reqId, 'ACCEPT');
    }
    return {
      ok: true,
      status: 'WAITING_OTHER',
      host_confirmed: req.host_confirmed,
      requester_confirmed: req.requester_confirmed,
      room_id: null,
    };
  },

  respondRequest: async (reqId, action) => {
    const req = store.requests.find((q) => q.id === reqId);
    if (!req) throw new Error('Request not found.');
    if (action === 'DECLINE') {
      req.status = 'DECLINED';
      return { ok: true, status: 'DECLINED', room_id: null };
    }
    req.status = 'ACCEPTED';
    const ride = store.rides.find((r) => r.id === req.ride_id);
    const creator = store.users[ride.creator_id];
    const requester = store.users[req.requester_id];
    ride.seats_taken = Math.min(ride.total_seats, ride.seats_taken + req.requester_party_size);
    if (ride.seats_taken >= ride.total_seats) ride.status = 'FULL';

    if (!store.room || store.room.status !== 'OPEN') {
      store.room = {
        id: makeId('rm'),
        primary_ride_id: ride.id,
        spot_code: ride.spot_code,
        spot_name: ride.spot_name,
        spot_short: ride.spot_short,
        pickup_label: 'SSN Main Gate',
        preferred_app: ride.preferred_app,
        preferred_app_label: ride.preferred_app_label,
        handshake_code: 'CORAL FALCON · 742',
        handshake_color: '#0f766e',
        cab_plate: '',
        status: 'OPEN',
        window_start: ride.window_start,
        window_end: ride.window_end,
        total_seats: ride.total_seats,
        total_riders: ride.seats_taken,
        vehicle_fit: { vehicle: ride.preferred_app_label },
        members: [
          {
            user_id: creator.id,
            alias: creator.alias,
            campus: creator.campus,
            phone_number: creator.phone_number,
            role: 'CREATOR',
            party_size: ride.party_size,
            roll_call: 'HEADING',
            delay_minutes: 0,
            checked_in: false,
          },
          {
            user_id: requester.id,
            alias: requester.alias,
            campus: requester.campus,
            phone_number: requester.phone_number,
            role: 'MEMBER',
            party_size: req.requester_party_size,
            roll_call: 'HEADING',
            delay_minutes: 0,
            checked_in: false,
          },
        ],
        messages: [
          {
            id: makeId('msg'),
            sender_id: requester.id,
            sender_alias: requester.alias,
            body: `${requester.alias} joined the ride group.`,
            is_system: true,
            created_at: nowIso(0),
          },
        ],
      };
      ride.room_id = store.room.id;
    } else if (!store.room.members.some((m) => m.user_id === requester.id)) {
      store.room.members.push({
        user_id: requester.id,
        alias: requester.alias,
        campus: requester.campus,
        phone_number: requester.phone_number,
        role: 'MEMBER',
        party_size: req.requester_party_size,
        roll_call: 'HEADING',
        delay_minutes: 0,
        checked_in: false,
      });
      store.room.total_riders = ride.seats_taken;
    }
    return { ok: true, status: 'ACCEPTED', room_id: store.room.id };
  },

  cancelRequest: async (reqId) => {
    const req = store.requests.find((q) => q.id === reqId);
    if (req) req.status = 'CANCELLED';
    return { ok: true };
  },

  joinWaitlist: async (rideId) => {
    const uid = store.activeUserId;
    if (!store.waitlist.some((w) => w.ride_id === rideId && w.user_id === uid)) {
      store.waitlist.push({ ride_id: rideId, user_id: uid });
    }
    return { ok: true };
  },

  leaveWaitlist: async (rideId) => {
    const uid = store.activeUserId;
    store.waitlist = store.waitlist.filter((w) => !(w.ride_id === rideId && w.user_id === uid));
    return { ok: true };
  },

  getActiveRoom: async () => {
    const uid = store.activeUserId;
    if (!store.room || store.room.status !== 'OPEN') return { room: null };
    if (!store.room.members.some((m) => m.user_id === uid)) return { room: null };
    return {
      room: {
        ...store.room,
        members: store.room.members.map((m) => ({ ...m, is_me: m.user_id === uid })),
      },
    };
  },

  sendRoomMessage: async (roomId, body) => {
    const u = store.users[store.activeUserId];
    const msg = {
      id: makeId('msg'),
      room_id: roomId,
      sender_id: u.id,
      sender_alias: u.alias,
      body,
      is_system: false,
      created_at: nowIso(0),
    };
    if (store.room) store.room.messages.push(msg);
    return { message: msg };
  },

  updateRollCall: async (roomId, roll_call, delay_minutes = 0) => {
    if (store.room) {
      const m = store.room.members.find((x) => x.user_id === store.activeUserId);
      if (m) {
        m.roll_call = roll_call;
        m.delay_minutes = delay_minutes;
      }
    }
    return { ok: true, roll_call, delay_minutes };
  },

  checkInRoom: async () => {
    if (store.room) {
      const m = store.room.members.find((x) => x.user_id === store.activeUserId);
      if (m) m.checked_in = true;
    }
    return { ok: true, checked_in: true };
  },

  updateCabPlate: async (roomId, cab_plate) => {
    if (store.room) store.room.cab_plate = cab_plate;
    return { ok: true, cab_plate };
  },

  completeRoom: async () => {
    if (store.room) {
      store.room.status = 'COMPLETED';
      const r = store.rides.find((x) => x.id === store.room.primary_ride_id);
      if (r) r.status = 'COMPLETED';
    }
    store.completedCount += 1;
    return { ok: true, status: 'COMPLETED' };
  },

  leaveRoom: async () => {
    if (store.room) {
      const leaving = store.room.members.find((m) => m.user_id === store.activeUserId);
      store.room.members = store.room.members.filter((m) => m.user_id !== store.activeUserId);
      const r = store.rides.find((x) => x.id === store.room.primary_ride_id);
      if (r && leaving) {
        r.seats_taken = Math.max(0, r.seats_taken - (leaving.party_size || 1));
        r.status = store.room.members.length ? 'ACTIVE' : 'CANCELLED';
      }
      if (!store.room.members.length) store.room.status = 'CLOSED';
    }
    return { ok: true };
  },

  flagCoRider: async () => ({ recorded: true, message: 'Flag recorded confidentially.' }),

  updateAlias: async (alias) => {
    store.users[store.activeUserId].alias = alias;
    return { user: getDemoUser() };
  },

  updatePhone: async (phone) => {
    store.users[store.activeUserId].phone_number = phone;
    return { user: getDemoUser() };
  },

  updateCloudState: async () => ({ ok: true }),
  logout: async () => ({ ok: true }),
  deleteMe: async () => ({ ok: true }),
};
