/**
 * RideSync — Minimal Share Text Helpers (zero charges, zero booking URLs, zero UPI/QR)
 */

export function buildSafetySummary(room) {
  const plateLine = room.cab_plate ? `Cab: ${room.cab_plate}` : 'Cab: (pending)';
  const appLine =
    room.preferred_app && room.preferred_app !== 'ANY'
      ? `App: ${room.preferred_app_label || room.preferred_app}`
      : null;
  const riders =
    room.total_riders ||
    (room.members ? room.members.reduce((s, m) => s + (m.party_size || 1), 0) : 1);

  return [
    'RideSync Trip Check-In',
    `SSN Main Gate → ${room.spot_name || room.spot_short}`,
    `${riders} verified SSN/SNUC student(s)`,
    appLine,
    plateLine,
    `Code: ${room.handshake_code}`,
  ]
    .filter(Boolean)
    .join('\n');
}

export function buildWhatsAppBridge(ride) {
  const start = new Date(ride.window_start);
  const timeStr = Number.isNaN(start.getTime())
    ? ''
    : start.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const openTxt = `${ride.seats_open} seat${ride.seats_open === 1 ? '' : 's'} open`;
  const appTxt =
    ride.preferred_app && ride.preferred_app !== 'ANY'
      ? ` · ${ride.preferred_app_label || ride.preferred_app}`
      : '';
  const womenTxt = ride.gender_pref === 'WOMEN_ONLY' ? ' · Women-only' : '';
  const shareUrl =
    ride.visibility === 'PUBLIC_BOARD'
      ? `${window.location.origin}/r/${encodeURIComponent(ride.id)}`
      : `${window.location.origin}/?spot=${encodeURIComponent(ride.spot_code)}`;
  return `SSN Main Gate → ${ride.spot_short} around ${timeStr} — ${openTxt}${appTxt}${womenTxt}. Join on RideSync: ${shareUrl}`;
}
