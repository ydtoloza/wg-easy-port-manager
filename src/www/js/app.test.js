/* eslint-env jest */

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const localStorageMock = {
  getItem: jest.fn(() => null),
  setItem: jest.fn(),
  theme: 'auto',
};

function loadAppOptions(windowExtra = {}) {
  let options;
  const context = {
    API: function API() {},
    Vue: function Vue(value) {
      options = value;
    },
    VueApexCharts: {},
    VueI18n: function VueI18n(value) {
      return value;
    },
    clearTimeout,
    console,
    document: {},
    localStorage: localStorageMock,
    messages: {},
    setTimeout,
    timeago: {},
    window: {
      WgEasyAppTemplate: { render: jest.fn(), staticRenderFns: [] },
      matchMedia: jest.fn(() => ({ matches: false })),
      ...windowExtra,
    },
  };
  const source = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');
  vm.runInNewContext(source, context);
  return options;
}

function client() {
  return {
    id: 'client1',
    name: 'client1',
    enabled: true,
    transferRx: 0,
    transferTx: 0,
    portForwards: [{
      id: 'rule1', proto: 'tcp', extPort: 8080, intPort: 80,
    }],
  };
}

describe('port-forward UI state', () => {
  afterEach(() => jest.useRealTimers());

  it('fails closed until server config explicitly enables forwarding', async () => {
    const options = loadAppOptions();
    expect(options.data.forwardingEnabled).toBe(false);

    const state = {
      ...options.data,
      authenticated: true,
      forwardingEnabled: true,
      api: {
        getClients: jest.fn().mockResolvedValue([]),
        getServerConfig: jest.fn().mockRejectedValue(new Error('unavailable')),
        getUsers: jest.fn().mockResolvedValue([]),
      },
      scheduleAutoProbe: jest.fn(),
    };

    await options.methods.refresh.call(state);

    expect(state.forwardingEnabled).toBe(false);
  });

  it('schedules a probe when forwarding transitions to enabled', async () => {
    const options = loadAppOptions();
    const currentClient = client();
    const signature = JSON.stringify([[
      currentClient.id,
      currentClient.enabled,
      currentClient.portForwards.map((rule) => [rule.id, rule.proto, rule.extPort, rule.intPort]),
    ]]);
    const state = {
      ...options.data,
      authenticated: true,
      clients: [currentClient],
      forwardingEnabled: false,
      lastPfSignature: signature,
      api: {
        getClients: jest.fn().mockResolvedValue([currentClient]),
        getServerConfig: jest.fn().mockResolvedValue({ forwardingEnabled: true }),
        getUsers: jest.fn().mockResolvedValue([]),
      },
      scheduleAutoProbe: jest.fn(),
      $set(target, key, value) {
        target[key] = value;
      },
    };

    await options.methods.refresh.call(state);

    expect(state.forwardingEnabled).toBe(true);
    expect(state.scheduleAutoProbe).toHaveBeenCalledTimes(1);
  });

  it('schedules only when a client section becomes expanded', () => {
    const options = loadAppOptions();
    const state = {
      expandedPfClients: {},
      scheduleAutoProbe: jest.fn(),
      persistPfExpanded: jest.fn(),
      $set(target, key, value) {
        target[key] = value;
      },
    };

    options.methods.togglePfExpanded.call(state, 'client1');
    options.methods.togglePfExpanded.call(state, 'client1');

    expect(state.scheduleAutoProbe).toHaveBeenCalledTimes(1);
    expect(state.persistPfExpanded).toHaveBeenCalledTimes(2);
  });

  it('re-arms one debounce timer instead of stacking probes', () => {
    jest.useFakeTimers();
    const options = loadAppOptions();
    const state = {
      forwardingEnabled: true,
      autoProbeTimer: null,
      runAutoProbe: jest.fn().mockResolvedValue(),
    };

    options.methods.scheduleAutoProbe.call(state);
    options.methods.scheduleAutoProbe.call(state);
    jest.advanceTimersByTime(2000);

    expect(state.runAutoProbe).toHaveBeenCalledTimes(1);
  });

  it('keeps the per-rule rate limit across repeated auto-probe runs', async () => {
    const options = loadAppOptions();
    const probePortForward = jest.fn().mockResolvedValue({ verdict: 'ok' });
    const state = {
      forwardingEnabled: true,
      clients: [client()],
      expandedPfClients: { client1: true },
      lastProbeAt: {},
      lastProbeVerdict: {},
      api: { probePortForward },
      isPfExpanded: options.methods.isPfExpanded,
      notify: jest.fn(),
      $t: jest.fn(),
      $set(target, key, value) {
        target[key] = value;
      },
    };

    await options.methods.runAutoProbe.call(state);
    await options.methods.runAutoProbe.call(state);

    expect(probePortForward).toHaveBeenCalledTimes(1);
    expect(state.lastProbeVerdict['client1:rule1']).toEqual(expect.objectContaining({ verdict: 'ok' }));
  });

  it('does not alert for protocol-indeterminate probe results', async () => {
    const options = loadAppOptions();
    const state = {
      forwardingEnabled: true,
      clients: [{
        ...client(),
        portForwards: [{
          id: 'rule1', proto: 'udp', extPort: 8080, intPort: 80,
        }],
      }],
      expandedPfClients: { client1: true },
      lastProbeAt: {},
      lastProbeVerdict: {},
      api: {
        probePortForward: jest.fn().mockResolvedValue({ verdict: 'indeterminate' }),
      },
      isPfExpanded: options.methods.isPfExpanded,
      notify: jest.fn(),
      $t: jest.fn(),
      $set(target, key, value) {
        target[key] = value;
      },
    };

    await options.methods.runAutoProbe.call(state);

    expect(state.notify).not.toHaveBeenCalled();
  });

  it('stays quiet for offline peers and notifies once per verdict change', async () => {
    const options = loadAppOptions();
    const api = { probePortForward: jest.fn().mockResolvedValue({ verdict: 'tunnel-down' }) };
    const state = {
      forwardingEnabled: true,
      clients: [client()],
      expandedPfClients: { client1: true },
      lastProbeAt: {},
      lastProbeVerdict: {},
      api,
      isPfExpanded: options.methods.isPfExpanded,
      notify: jest.fn(),
      $t: jest.fn((key) => key),
      $set(target, key, value) {
        target[key] = value;
      },
    };

    await options.methods.runAutoProbe.call(state);
    expect(state.notify).not.toHaveBeenCalled();

    api.probePortForward.mockResolvedValue({ verdict: 'unreachable' });
    state.lastProbeAt = {};
    await options.methods.runAutoProbe.call(state);
    expect(state.notify).toHaveBeenCalledTimes(1);

    state.lastProbeAt = {};
    await options.methods.runAutoProbe.call(state);
    expect(state.notify).toHaveBeenCalledTimes(1);

    api.probePortForward.mockResolvedValue({ verdict: 'ok' });
    state.lastProbeAt = {};
    await options.methods.runAutoProbe.call(state);
    expect(state.notify).toHaveBeenCalledTimes(1);
  });
});

describe('traffic', () => {
  it('defaults to the dark theme and toggles between dark and light', () => {
    const stored = localStorageMock.theme;
    delete localStorageMock.theme; // no saved preference
    const options = loadAppOptions();
    localStorageMock.theme = stored;
    expect(options.data.uiTheme).toBe('dark');
    expect(loadAppOptions().data.uiTheme).toBe('auto'); // a saved choice is kept
    const state = { uiTheme: 'dark', theme: 'dark', setTheme: jest.fn() };
    options.methods.toggleTheme.call(state);
    expect(state.uiTheme).toBe('light');
    expect(state.setTheme).toHaveBeenCalledWith('light');
  });

  it('keeps y-axis rate labels distinct for half-step ticks', () => {
    const options = loadAppOptions();
    const fmt = options.computed.trafficPanelOptions.call({ theme: 'dark' }).yaxis.labels.formatter;
    const labels = [0, 0.5e6, 1e6, 1.5e6, 2e6, 2.5e6, 3e6].map(fmt);
    expect(new Set(labels).size).toBe(labels.length);
    expect(fmt(2.5e6)).toBe('2.5 MB/s');
    expect(fmt(3e6)).toBe('3 MB/s');
  });

  it('computes legend stats for the displayed window, integrating bytes per interval', () => {
    const options = loadAppOptions();
    // wg0 tx = clients' download, rx = clients' upload; samples 2 s apart.
    const bw = [{ t: 0, rx: 100, tx: 1000 }, { t: 2000, rx: 300, tx: 3000 }, { t: 4000, rx: 200, tx: 2000 }];
    const stats = options.computed.trafficStats.call({ trafficBw: bw });
    expect(stats.download).toEqual({
      now: 2000, avg: 2000, peak: 3000, total: (3000 + 2000) * 2,
    });
    expect(stats.upload.total).toBe((300 + 200) * 2);
    expect(options.computed.trafficStats.call({ trafficBw: [] }).download.total).toBe(0);
  });

  it('reads the live rates from the realtime window, whatever the range', () => {
    const options = loadAppOptions();
    const traffic = { history: { wg0: [{ t: 1, rx: 1, tx: 2 }, { t: 2, rx: 30, tx: 400 }] } };
    expect(options.computed.trafficNow.call({ traffic, trafficRange: '30d' })).toEqual({ download: 400, upload: 30 });
    expect(options.computed.trafficNow.call({ traffic: null })).toEqual({ download: null, upload: null });
  });

  it('shows each client the rate of its own peer, or a dash when unknown', () => {
    const options = loadAppOptions();
    const state = { traffic: { peers: [{ id: 'KEY', rxSpeed: 10, txSpeed: 2000 }] }, fmtSpeed: options.methods.fmtSpeed };
    const rate = (c) => options.methods.clientRate.call(state, c);
    // What the server transmits is what the client downloads.
    expect(rate({ enabled: true, publicKey: 'KEY' })).toEqual({ download: '2 KB/s', upload: '10 B/s' });
    expect(rate({ enabled: true, publicKey: 'OTHER' })).toEqual({ download: '—', upload: '—' });
    expect(rate({ enabled: false, publicKey: 'KEY' })).toEqual({ download: '—', upload: '—' });
  });

  it('builds bandwidth series, peaks and totals text', () => {
    const options = loadAppOptions();
    const bw = [{ t: 1, rx: 1000, tx: 500 }, { t: 2, rx: 3000, tx: 1500 }];
    const state = {
      traffic: { history: { wg0: bw } },
      trafficBw: bw,
      trafficSummary: null,
      $t: (key) => key,
    };
    expect(options.computed.trafficBw.call(state)).toHaveLength(2);
    const series = options.computed.trafficBwSeries.call(state);
    expect(series).toEqual([
      { key: 'download', name: 'ui.download', data: [{ x: 1, y: 500 }, { x: 2, y: 1500 }] },
      { key: 'upload', name: 'ui.upload', data: [{ x: 1, y: 1000 }, { x: 2, y: 3000 }] },
    ]);
    // 30d averages hourly samples into local-day buckets.
    const hour = 3600 * 1000;
    const start = new Date(2026, 0, 1, 0).getTime();
    const hourly = Array.from({ length: 30 }, (_, i) => ({ t: start + i * hour, rx: i, tx: 2 * i }));
    const ranged = options.computed.trafficBwSeries.call({ ...state, trafficRange: '30d', trafficBw: hourly });
    expect(ranged[0].data).toEqual([{ x: start, y: 23 }, { x: new Date(2026, 0, 2).getTime(), y: 53 }]);
    const visible = options.computed.trafficChartSeries.call({ trafficBwSeries: series, trafficHidden: { upload: true } });
    expect(visible.map((s) => s.key)).toEqual(['download']);
    const peak = options.computed.trafficPeak.call(state);
    expect(peak).toEqual({ rx: 3000, tx: 1500 });
    expect(options.computed.trafficPeakMax.call({ ...state, trafficPeak: peak })).toBe(3000);
    expect(options.methods.fmtBytes()).toBe('-');
    expect(options.methods.fmtBytes(0)).toBe('0 B');
    expect(options.methods.fmtBytes(1536)).toBe('1.5 KB');
    expect(options.methods.fmtSpeed(1500)).toBe('1.5 KB/s');
  });

  it('prefers the range snapshot over realtime while a historic range is active', async () => {
    const options = loadAppOptions();
    const snapshot = {
      range: '24h',
      wg0: [{ t: 1, rx: 7000, tx: 700 }],
      cpu: [{ t: 1, v: 50 }],
      procCpu: [{ t: 1, v: 5 }],
      mem: [{ t: 1, v: 60 }],
      procMem: [{ t: 1, v: 6 }],
    };
    const state = {
      trafficRange: '24h',
      trafficRangeData: snapshot,
      trafficRangeAt: 0,
      traffic: { history: { wg0: [{ t: 2, rx: 100, tx: 10 }] } },
      api: { getTrafficHistory: jest.fn() },
    };
    expect(options.computed.trafficBw.call(state)).toEqual(snapshot.wg0);
    expect(options.computed.trafficAvg.call({ ...state, trafficBw: snapshot.wg0 })).toEqual({ rx: 7000, tx: 700 });
    expect(options.computed.trafficCpuSeries.call({ ...state, $t: (key) => key })[0].data).toEqual([{ x: 1, y: 50 }]);

    state.trafficRange = 'realtime';
    expect(options.computed.trafficBw.call(state)).toEqual([{ t: 2, rx: 100, tx: 10 }]);
  });
});

describe('notification center', () => {
  afterEach(() => {
    localStorageMock.getItem.mockReset();
    localStorageMock.getItem.mockImplementation(() => null);
    localStorageMock.setItem.mockClear();
  });

  function notificationState(options) {
    return {
      toasts: [],
      toastId: 0,
      notificationLogId: 0,
      notifications: [],
      notificationsReadAt: 0,
      showNotifications: false,
      dismissToast: options.methods.dismissToast,
      logNotification: options.methods.logNotification,
      persistNotifications: options.methods.persistNotifications,
      markNotificationsRead: options.methods.markNotificationsRead,
    };
  }

  it('logs every toast into the durable history and persists it', () => {
    const options = loadAppOptions();
    const state = notificationState(options);
    options.methods.notify.call(state, 'probe failed', 'error', 5);
    expect(state.notifications).toHaveLength(1);
    expect(state.notifications[0].msg).toBe('probe failed');
    expect(localStorageMock.setItem).toHaveBeenCalledWith('wgNotifications', expect.stringContaining('probe failed'));
  });

  it('caps the in-memory log and persists only the newest slice', () => {
    const options = loadAppOptions();
    const state = notificationState(options);
    for (let i = 0; i < 120; i += 1) options.methods.logNotification.call(state, `n${i}`, 'error');
    expect(state.notifications).toHaveLength(100);
    expect(JSON.parse(localStorageMock.setItem.mock.calls.at(-1)[1])).toHaveLength(50);
  });

  it('marks entries read when the panel opens and clears on demand', () => {
    const options = loadAppOptions();
    const state = notificationState(options);
    options.methods.logNotification.call(state, 'hello', 'info');
    expect(options.computed.unreadCount.call(state)).toBe(1);
    options.methods.toggleNotifications.call(state);
    expect(state.showNotifications).toBe(true);
    expect(options.computed.unreadCount.call(state)).toBe(0);
    options.methods.clearNotifications.call(state);
    expect(state.notifications).toHaveLength(0);
  });

  it('keeps newest notifications first in the panel slice', () => {
    const options = loadAppOptions();
    const state = {
      notifications: [
        {
          id: 1, msg: 'old', type: 'error', at: 1,
        },
        {
          id: 2, msg: 'new', type: 'error', at: 2,
        },
      ],
    };
    expect(options.computed.notificationsSlice.call(state).map((entry) => entry.id)).toEqual([2, 1]);
  });
});

describe('random port generator', () => {
  it('draws inside the configured window avoiding used and blocked ports', () => {
    const options = loadAppOptions();
    const state = {
      forwardingEnabled: true,
      clients: [{
        id: 'a',
        portForwards: [{
          id: 'r1', proto: 'tcp', extPort: 5000, intPort: 80,
        }],
      }],
      publicServerConfig: {
        portFwdMin: 4998, portFwdMax: 5002, port: 51820, configPort: 51821,
      },
      newPf: {},
      pfError: 'stale',
      getNewPf: options.methods.getNewPf,
      usedExternalPorts: options.methods.usedExternalPorts,
      notify: jest.fn(),
      $t: (key) => key,
      $set(target, key, value) {
        target[key] = value;
      },
    };
    options.methods.randomPortFor.call(state, { id: 'a' });
    const pf = state.newPf.a;
    expect(pf.extPort).not.toBe(5000); // already assigned to this peer
    expect(pf.extPort).toBeGreaterThanOrEqual(4998);
    expect(pf.extPort).toBeLessThanOrEqual(5002);
    expect(pf.intPort).toBe(pf.extPort); // seeding default mirrors the draw
    expect(state.pfError).toBeNull();
    expect(state.notify).not.toHaveBeenCalled();
  });

  it('notifies when the configured window has no free port left', () => {
    const options = loadAppOptions();
    const state = {
      forwardingEnabled: true,
      clients: [{
        id: 'a',
        portForwards: [{
          id: 'r1', proto: 'tcp', extPort: 5000, intPort: 80,
        }],
      }],
      publicServerConfig: {
        portFwdMin: 5000, portFwdMax: 5000, port: 51820, configPort: 51821,
      },
      newPf: {},
      pfError: null,
      getNewPf: options.methods.getNewPf,
      usedExternalPorts: options.methods.usedExternalPorts,
      notify: jest.fn(),
      $t: (key) => key,
      $set(target, key, value) {
        target[key] = value;
      },
    };
    options.methods.randomPortFor.call(state, { id: 'a' });
    expect(state.newPf.a.extPort).toBeNull(); // entry exists but was never filled
    expect(state.notify).toHaveBeenCalledWith('pf.randomPortNone', 'error');
  });

  it('prefers ports outside the ephemeral range, falling back when forced', () => {
    const options = loadAppOptions();
    // Full window: the draw must land outside 32768-60999 (project constraint).
    const wide = {
      forwardingEnabled: true,
      clients: [{ id: 'a', portForwards: [] }],
      publicServerConfig: {
        portFwdMin: 1024, portFwdMax: 65535, port: 51820, configPort: 51821,
      },
      newPf: {},
      pfError: null,
      getNewPf: options.methods.getNewPf,
      usedExternalPorts: options.methods.usedExternalPorts,
      notify: jest.fn(),
      $t: (key) => key,
      $set(target, key, value) {
        target[key] = value;
      },
    };
    for (let i = 0; i < 20; i += 1) {
      options.methods.randomPortFor.call(wide, { id: 'a' });
      const port = wide.newPf.a.extPort;
      expect(port).toBeGreaterThanOrEqual(1024);
      // Outside 32768-60999: below it or above it both count.
      const inEphemeral = port >= 32768 && port <= 60999;
      expect(inEphemeral).toBe(false);
    }
    // A window entirely inside the ephemeral range still yields a port.
    const forced = {
      ...wide,
      publicServerConfig: {
        portFwdMin: 40000, portFwdMax: 40100, port: 51820, configPort: 51821,
      },
    };
    options.methods.randomPortFor.call(forced, { id: 'a' });
    expect(forced.newPf.a.extPort).toBeGreaterThanOrEqual(40000);
    expect(forced.newPf.a.extPort).toBeLessThanOrEqual(40100);
  });

  it('does nothing while the forwarding kill switch is engaged', () => {
    const options = loadAppOptions();
    const state = {
      forwardingEnabled: false,
      clients: [],
      publicServerConfig: null,
      newPf: {},
      getNewPf: options.methods.getNewPf,
      usedExternalPorts: options.methods.usedExternalPorts,
      notify: jest.fn(),
      $t: (key) => key,
    };
    options.methods.randomPortFor.call(state, { id: 'a' });
    expect(state.newPf.a).toBeUndefined();
    expect(state.notify).not.toHaveBeenCalled();
  });
});

describe('port-forwarding panel persistence', () => {
  afterEach(() => {
    localStorageMock.getItem.mockReset();
    localStorageMock.getItem.mockImplementation(() => null);
    localStorageMock.setItem.mockClear();
  });

  it('hydrates expanded sections from localStorage, ignoring stale values', () => {
    const options = loadAppOptions();
    localStorageMock.getItem.mockImplementation((key) => (key === 'pfExpanded' ? '{"client1":true,"client2":false,"bad": "nope"}' : null));
    const state = { notifications: [], notificationsReadAt: 0, expandedPfClients: {} };
    options.methods.hydratePersistentState.call(state);
    expect(state.expandedPfClients).toEqual({ client1: true });
  });

  it('stores only expanded sections when toggling, collapsed by default', () => {
    const options = loadAppOptions();
    const state = {
      expandedPfClients: { client1: true },
      scheduleAutoProbe: jest.fn(),
      persistPfExpanded: options.methods.persistPfExpanded,
      $set(target, key, value) {
        target[key] = value;
      },
    };
    options.methods.togglePfExpanded.call(state, 'client1'); // collapse
    expect(localStorageMock.setItem).toHaveBeenLastCalledWith('pfExpanded', '{}');
    options.methods.togglePfExpanded.call(state, 'client3'); // expand
    expect(localStorageMock.setItem).toHaveBeenLastCalledWith('pfExpanded', '{"client3":true}');
    expect(state.scheduleAutoProbe).toHaveBeenCalledTimes(1);
  });

  it('loads sections collapsed even when the peer already has forwards', async () => {
    const options = loadAppOptions();
    const state = {
      ...options.data,
      authenticated: true,
      forwardingEnabled: true,
      clients: null,
      expandedPfClients: {},
      newPf: {},
      lastPfSignature: null,
      lastProbeAt: {},
      lastProbeVerdict: {},
      refreshGeneration: 0,
      chartsEnabled: false,
      api: {
        getClients: jest.fn().mockResolvedValue([client()]),
        getServerConfig: jest.fn().mockResolvedValue({ forwardingEnabled: true, portFwdMin: 1024, portFwdMax: 65535 }),
        getUsers: jest.fn().mockResolvedValue([]),
      },
      scheduleAutoProbe: jest.fn(),
      $set(target, key, value) {
        target[key] = value;
      },
    };
    await options.methods.refresh.call(state);
    expect(state.expandedPfClients).toEqual({});
    expect(state.publicServerConfig).toEqual(expect.objectContaining({ portFwdMin: 1024 }));
  });

  it('prunes probe bookkeeping when rules disappear', async () => {
    const options = loadAppOptions();
    const state = {
      ...options.data,
      authenticated: true,
      forwardingEnabled: true,
      clients: null,
      expandedPfClients: {},
      newPf: {},
      lastPfSignature: null,
      lastProbeAt: { 'gone:r1': 1 },
      lastProbeVerdict: { 'gone:r1': { verdict: 'ok', at: 1 } },
      refreshGeneration: 0,
      chartsEnabled: false,
      api: {
        getClients: jest.fn().mockResolvedValue([]),
        getServerConfig: jest.fn().mockResolvedValue({ forwardingEnabled: true }),
        getUsers: jest.fn().mockResolvedValue([]),
      },
      scheduleAutoProbe: jest.fn(),
      $set(target, key, value) {
        target[key] = value;
      },
    };
    await options.methods.refresh.call(state);
    expect(state.lastProbeAt).toEqual({});
    expect(state.lastProbeVerdict).toEqual({});
  });
});

describe('reachability', () => {
  it('maps probe verdicts to a group and a status mark', () => {
    const { methods } = loadAppOptions();
    const map = (verdict) => [methods.verdictGroup(verdict), methods.verdictIcon.call(methods, verdict)];
    expect(map('ok')).toEqual(['ok', 'ok']);
    expect(map('dnat-local')).toEqual(['ok', 'warn']);
    expect(map('unreachable')).toEqual(['problems', 'bad']);
    expect(map('rule-missing')).toEqual(['problems', 'bad']);
    expect(map('tunnel-down')).toEqual(['problems', 'bad']);
    expect(map('indeterminate')).toEqual(['unknown', 'none']);
    expect(map(null)).toEqual(['unknown', 'none']);
  });

  it('lets the live client state win over the last probe', () => {
    const { methods } = loadAppOptions();
    const state = { ...methods, forwardingEnabled: true, lastProbeVerdict: { 'c:r': { verdict: 'ok', at: 1 }, 'c:old': { verdict: 'tunnel-down', at: 1 } } };
    const verdict = (c, id = 'r') => methods.ruleVerdict.call(state, {
      id: 'c', enabled: true, online: true, ...c,
    }, { id });
    expect(verdict({})).toBe('ok');
    expect(verdict({ online: false })).toBe('tunnel-down');
    expect(verdict({ enabled: false })).toBeNull();
    expect(verdict({}, 'old')).toBeNull(); // back online: the old "offline" result is void
    state.forwardingEnabled = false;
    expect(verdict({ online: false })).toBeNull();
  });

  it('describes one problem and opens it, or counts several and opens the list', () => {
    const { methods, computed } = loadAppOptions();
    const row = (verdict) => ({ client: { id: 'c', name: 'pc' }, rule: { extPort: 3389 }, verdict });
    const state = {
      portProblems: [row('tunnel-down')], jumpToPeer: jest.fn(), scheduleAutoProbe: jest.fn(), navigate: jest.fn(), $t: (key) => key,
    };
    expect(computed.problemText.call(state)).toBe('ui.problemOffline');
    methods.reviewProblems.call(state);
    expect(state.jumpToPeer).toHaveBeenCalledWith('c');
    expect(state.scheduleAutoProbe).toHaveBeenCalledTimes(1);

    state.portProblems = [row('unreachable'), row('tunnel-down')];
    expect(computed.problemText.call(state)).toBe('ui.problemMany');
    methods.reviewProblems.call(state);
    expect(state.allPortsStatus).toBe('problems');
    expect(state.navigate).toHaveBeenCalledWith('ports');
  });

  it('probes the client on screen even if it was never opened', async () => {
    const options = loadAppOptions();
    const [shown, other] = [client(), { ...client(), id: 'client2' }];
    const state = {
      forwardingEnabled: true,
      clients: [shown, other],
      selectedClient: shown,
      expandedPfClients: {},
      lastProbeAt: {},
      lastProbeVerdict: {},
      api: { probePortForward: jest.fn().mockResolvedValue({ verdict: 'ok' }) },
      isPfExpanded: options.methods.isPfExpanded,
      $set(target, key, value) {
        target[key] = value;
      },
    };
    await options.methods.runAutoProbe.call(state);
    expect(state.api.probePortForward.mock.calls).toEqual([[{ clientId: 'client1', ruleId: 'rule1' }]]);
  });

  it('lists probe entries newest first for the notification panel', () => {
    const options = loadAppOptions();
    const state = {
      clients: [
        {
          id: 'c1',
          portForwards: [{
            id: 'r1', proto: 'tcp', extPort: 8080, intPort: 80,
          }],
        },
        {
          id: 'c2',
          portForwards: [{
            id: 'r2', proto: 'udp', extPort: 53, intPort: 53,
          }],
        },
      ],
      lastProbeVerdict: {
        'c1:r1': { verdict: 'ok', at: 10 },
        'c2:r2': { verdict: 'indeterminate', at: 20 },
      },
    };
    expect(options.methods.probeEntries.call(state).map((entry) => entry.rule.id)).toEqual(['r2', 'r1']);
  });
});

describe('all-ports consolidated view', () => {
  function portsState(options) {
    const state = {
      ...options.methods,
      forwardingEnabled: true,
      $t: (key) => key,
      clients: [
        {
          id: 'a',
          name: 'alpha',
          enabled: true,
          online: true,
          portForwards: [{
            id: 'r1', proto: 'tcp', extPort: 8080, intPort: 80,
          }],
        },
        {
          id: 'b',
          name: 'beta',
          enabled: true,
          online: true,
          portForwards: [
            {
              id: 'r2', proto: 'udp', extPort: 27015, intPort: 27015,
            },
            {
              id: 'r3', proto: 'both', extPort: 51413, intPort: 51413,
            },
          ],
        },
      ],
      lastProbeVerdict: {
        'a:r1': { verdict: 'ok', at: 30 },
        'b:r2': { verdict: 'unreachable', at: 20 },
      },
      allPortsSearch: '',
      allPortsProto: 'all',
      allPortsStatus: 'all',
    };
    state.portRows = options.computed.portRows.call(state);
    return state;
  }

  it('aggregates every rule with its verdict, problems first, then by external port', () => {
    const options = loadAppOptions();
    const rows = options.computed.allPortsRows.call(portsState(options));
    expect(rows.map((row) => row.rule.extPort)).toEqual([27015, 8080, 51413]);
    expect(rows[1].verdict).toBe('ok');
    expect(rows.find((row) => row.rule.id === 'r3').verdict).toBeNull();
    expect(options.computed.totalPortRules.call(portsState(options))).toBe(3);
    const counts = options.computed.portFilters.call(portsState(options)).map(({ id, count }) => [id, count]);
    expect(counts).toEqual([['all', 3], ['problems', 1], ['ok', 1], ['unknown', 1]]);
  });

  it('filters by search text, protocol and probe status', () => {
    const options = loadAppOptions();
    const state = portsState(options);

    state.allPortsSearch = 'alp';
    expect(options.computed.allPortsRows.call(state)).toHaveLength(1);
    state.allPortsSearch = '27015';
    expect(options.computed.allPortsRows.call(state).map((row) => row.rule.id)).toEqual(['r2']);
    state.allPortsSearch = '';

    state.allPortsProto = 'udp';
    expect(options.computed.allPortsRows.call(state).map((row) => row.rule.id)).toEqual(['r2']);
    state.allPortsProto = 'all';

    state.allPortsStatus = 'ok';
    expect(options.computed.allPortsRows.call(state).map((row) => row.rule.id)).toEqual(['r1']);
    state.allPortsStatus = 'problems';
    expect(options.computed.allPortsRows.call(state).map((row) => row.rule.id)).toEqual(['r2']);
    state.allPortsStatus = 'unknown';
    expect(options.computed.allPortsRows.call(state).map((row) => row.rule.id)).toEqual(['r3']);
  });

  it('jumpToPeer expands the peer section, persists, schedules a probe and opens the detail', () => {
    const options = loadAppOptions();
    localStorageMock.setItem.mockClear();
    const state = {
      expandedPfClients: {},
      persistPfExpanded: options.methods.persistPfExpanded,
      scheduleAutoProbe: jest.fn(),
      navigate: jest.fn(),
      $set(target, key, value) {
        target[key] = value;
      },
    };
    options.methods.jumpToPeer.call(state, 'client9');
    expect(state.expandedPfClients.client9).toBe(true);
    expect(localStorageMock.setItem).toHaveBeenCalledWith('pfExpanded', '{"client9":true}');
    expect(state.scheduleAutoProbe).toHaveBeenCalledTimes(1);
    expect(state.navigate).toHaveBeenCalledWith('client', 'client9');
    // Already expanded: no double probe scheduling.
    options.methods.jumpToPeer.call(state, 'client9');
    expect(state.scheduleAutoProbe).toHaveBeenCalledTimes(1);
  });
});

describe('views and client list', () => {
  it('maps the hash to the current view and navigates by setting it', () => {
    const location = { hash: '' };
    const options = loadAppOptions({ location });
    const state = { view: null, viewClientId: null, resetServerConfig: jest.fn() };
    const route = (hash) => {
      location.hash = hash;
      options.methods.applyRoute.call(state);
      return [state.view, state.viewClientId];
    };
    expect(route('')).toEqual(['panel', null]);
    expect(route('#/ports')).toEqual(['ports', null]);
    expect(route('#/users')).toEqual(['users', null]);
    expect(route('#/traffic')).toEqual(['traffic', null]);
    expect(state.resetServerConfig).not.toHaveBeenCalled();
    expect(route('#/server')).toEqual(['server', null]);
    expect(state.resetServerConfig).toHaveBeenCalledTimes(1);
    expect(route('#/client/a%2Fb')).toEqual(['client', 'a/b']);
    expect(route('#/unknown')).toEqual(['panel', null]);

    state.applyRoute = jest.fn();
    options.methods.navigate.call(state, 'ports');
    expect(location.hash).toBe('#/ports');
    options.methods.navigate.call(state, 'panel');
    expect(location.hash).toBe('');
    options.methods.navigate.call(state, 'client', 'a/b');
    expect(location.hash).toBe('#/client/a%2Fb');
    // Same hash: no hashchange event will fire, so the route is applied directly.
    options.methods.navigate.call(state, 'client', 'a/b');
    expect(state.applyRoute).toHaveBeenCalledTimes(1);
  });

  it('filters clients by search text and status', () => {
    const options = loadAppOptions();
    const clients = [
      {
        id: 'a', name: 'nas-casa', address: '10.8.0.2', enabled: true, online: true,
      },
      {
        id: 'b', name: 'laptop', address: '10.8.0.3', enabled: true, online: false,
      },
      {
        id: 'c', name: 'tablet', address: '10.8.0.4', enabled: false, online: false,
      },
    ];
    const ids = (state) => options.computed.filteredClients.call({ clients, ...state }).map((c) => c.id);
    expect(ids({ clientSearch: '', clientFilter: 'all' })).toEqual(['a', 'b', 'c']);
    expect(ids({ clientSearch: '10.8.0.3', clientFilter: 'all' })).toEqual(['b']);
    expect(ids({ clientSearch: 'NAS', clientFilter: 'all' })).toEqual(['a']);
    expect(ids({ clientSearch: '', clientFilter: 'online' })).toEqual(['a']);
    expect(ids({ clientSearch: '', clientFilter: 'offline' })).toEqual(['b']);
    expect(ids({ clientSearch: '', clientFilter: 'disabled' })).toEqual(['c']);
    expect(options.computed.onlineCount.call({ clients })).toBe(1);
    expect(options.computed.viewClient.call({ clients, viewClientId: 'b' }).name).toBe('laptop');
    expect(options.computed.viewClient.call({ clients, viewClientId: 'zz' })).toBeNull();
    const counts = options.computed.clientFilters.call({ clients, onlineCount: 1, $t: (key) => key }).map((f) => f.count);
    expect(counts).toEqual([3, 1, 1, 1]);
    // Side panel: the routed client; without one, the first; never another when it is gone.
    const selected = (state) => options.computed.selectedClient.call({ clients, ...state });
    expect(selected({ viewClientId: null })).toBe(clients[0]);
    expect(selected({ viewClientId: 'b', viewClient: clients[1] })).toBe(clients[1]);
    expect(selected({ viewClientId: 'zz', viewClient: null })).toBeNull();
    expect(selected({ clients: null, viewClientId: null })).toBeNull();
  });

  it('maps each linked client to its user', () => {
    const options = loadAppOptions();
    const users = [{ id: 'u1', name: 'ana', clientIds: ['a', 'b'] }, { id: 'u2', name: 'luis', clientIds: [] }];
    const owners = options.computed.ownerByClient.call({ users });
    expect(owners.a.name).toBe('ana');
    expect(owners.b.id).toBe('u1');
    expect(owners.c).toBeUndefined();
  });
});

describe('server settings', () => {
  function serverState(options, result) {
    return {
      ...options.data,
      ...options.methods,
      forwardingEnabled: true,
      publicServerConfig: { host: 'old', forwardingEnabled: true },
      serverConfigEdit: { host: 'new', forwardingEnabled: true },
      api: { updateServerConfig: result },
      notify: jest.fn(),
      refresh: jest.fn().mockResolvedValue(),
      scheduleAutoProbe: jest.fn(),
      $t: (key) => key,
    };
  }

  it('saves the form without touching the kill switch, and keeps edits when it fails', async () => {
    const options = loadAppOptions();
    const save = jest.fn().mockRejectedValueOnce(new Error('bad host')).mockResolvedValue({ host: 'new', forwardingEnabled: true });
    const state = serverState(options, save);
    state.saveServerConfig();
    await new Promise(setImmediate);
    expect(save).toHaveBeenCalledWith({ host: 'new' });
    expect(state.notify).toHaveBeenLastCalledWith('bad host');
    expect(state.serverConfigEdit.host).toBe('new');
    expect(state.serverConfigSaving).toBe(false);

    state.saveServerConfig();
    await new Promise(setImmediate);
    expect(state.publicServerConfig.host).toBe('new');
    expect(state.notify).toHaveBeenLastCalledWith('server.saved', 'success');
  });

  it('asks before disabling port forwarding and sends only that change', async () => {
    const confirm = jest.fn().mockReturnValueOnce(false).mockReturnValue(true);
    const options = loadAppOptions({ confirm });
    const save = jest.fn().mockResolvedValue({ host: 'old', forwardingEnabled: false });
    const state = serverState(options, save);
    state.toggleForwarding();
    expect(save).not.toHaveBeenCalled();
    state.toggleForwarding();
    await new Promise(setImmediate);
    expect(save).toHaveBeenCalledWith({ forwardingEnabled: false });
    expect(state.forwardingEnabled).toBe(false);
    expect(state.serverConfigEdit.host).toBe('new'); // unsaved form edits survive
  });
});

describe('session and connection loss', () => {
  const makeState = (options, refreshError) => ({
    ...options.data,
    ...options.methods,
    authenticated: true,
    clients: [client()],
    refresh: jest.fn().mockRejectedValue(refreshError),
    refreshTraffic: jest.fn().mockResolvedValue(),
    schedulePoll: jest.fn(),
    notify: jest.fn(),
    $t: (key) => key,
  });

  beforeEach(() => jest.spyOn(console, 'error').mockImplementation(() => {}));
  afterEach(() => jest.restoreAllMocks());

  it('returns to the login when the session expired', async () => {
    const options = loadAppOptions();
    const state = makeState(options, Object.assign(new Error('Not Logged In'), { status: 401 }));
    await state.poll();
    expect(state.authenticated).toBe(false);
    expect(state.clients).toBeNull();
    expect(state.notify).toHaveBeenCalledWith('ui.sessionExpired', 'info');
  });

  it('keeps polling, slower, while the server is unreachable and recovers', async () => {
    const options = loadAppOptions();
    const state = makeState(options, new Error('Failed to fetch'));
    for (let i = 0; i < 3; i += 1) await state.poll(); // eslint-disable-line no-await-in-loop
    expect(state.authenticated).toBe(true);
    expect(state.pollFailures).toBe(3);
    expect(state.schedulePoll).toHaveBeenLastCalledWith(5000);

    state.refresh.mockResolvedValue();
    await state.poll();
    expect(state.pollFailures).toBe(0);
    expect(state.schedulePoll).toHaveBeenLastCalledWith(1000);
  });

  it('starts polling even when the first load fails', async () => {
    const options = loadAppOptions();
    const state = makeState(options, new Error('Failed to fetch'));
    state.api = {
      getSession: jest.fn().mockResolvedValue({ authenticated: true, requiresPassword: true }),
      getChartType: jest.fn().mockResolvedValue(0),
      getLang: jest.fn().mockResolvedValue(null),
    };
    await state.initialize();
    expect(state.schedulePoll).toHaveBeenCalled();
  });
});
