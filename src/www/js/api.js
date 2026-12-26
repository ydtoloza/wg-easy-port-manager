/* eslint-disable no-unused-vars */
/* eslint-disable no-undef */

'use strict';

class API {

  async call({ method, path, body }) {
    const res = await fetch(`./api${path}`, {
      method,
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
      },
      body: body
        ? JSON.stringify(body)
        : undefined,
    });

    if (res.status === 204) {
      return undefined;
    }

    const text = await res.text();
    let json;
    try {
      json = text ? JSON.parse(text) : undefined;
    } catch {
      if (!res.ok) throw Object.assign(new Error(text || res.statusText), { status: res.status });
      throw new Error('El servidor devolvió una respuesta inválida.');
    }

    if (!res.ok) {
      // Error bodies may be `{ error: 'message' }`, an envelope
      // `{ error: { code, message } }`, `{ message }` or plain text.
      const envelope = json && typeof json.error === 'object' && json.error !== null
        ? (json.error.message || json.error.code)
        : (json && (json.error || json.message));
      throw Object.assign(new Error(envelope || res.statusText), { status: res.status });
    }

    return json;
  }

  async getRelease() {
    return this.call({
      method: 'get',
      path: '/release',
    });
  }

  async getLang() {
    return this.call({
      method: 'get',
      path: '/lang',
    });
  }

  async getUiTrafficStats() {
    return this.call({
      method: 'get',
      path: '/ui-traffic-stats',
    });
  }

  async getChartType() {
    return this.call({
      method: 'get',
      path: '/ui-chart-type',
    });
  }

  async getSession() {
    return this.call({
      method: 'get',
      path: '/session',
    });
  }

  async createSession({ password }) {
    return this.call({
      method: 'post',
      path: '/session',
      body: { password },
    });
  }

  async deleteSession() {
    return this.call({
      method: 'delete',
      path: '/session',
    });
  }

  async getClients() {
    return this.call({
      method: 'get',
      path: '/wireguard/client',
    }).then((clients) => clients.map((client) => ({
      ...client,
      createdAt: new Date(client.createdAt),
      updatedAt: new Date(client.updatedAt),
      latestHandshakeAt: client.latestHandshakeAt !== null
        ? new Date(client.latestHandshakeAt)
        : null,
    })));
  }

  async createClient({ name }) {
    return this.call({
      method: 'post',
      path: '/wireguard/client',
      body: { name },
    });
  }

  async deleteClient({ clientId }) {
    const id = encodeURIComponent(clientId);
    return this.call({
      method: 'delete',
      path: `/wireguard/client/${id}`,
    });
  }

  async enableClient({ clientId }) {
    const id = encodeURIComponent(clientId);
    return this.call({
      method: 'post',
      path: `/wireguard/client/${id}/enable`,
    });
  }

  async disableClient({ clientId }) {
    const id = encodeURIComponent(clientId);
    return this.call({
      method: 'post',
      path: `/wireguard/client/${id}/disable`,
    });
  }

  async updateClientName({ clientId, name }) {
    const id = encodeURIComponent(clientId);
    return this.call({
      method: 'put',
      path: `/wireguard/client/${id}/name/`,
      body: { name },
    });
  }

  async updateClientKeepalive({ clientId, persistentKeepalive }) {
    const id = encodeURIComponent(clientId);
    return this.call({
      method: 'put',
      path: `/wireguard/client/${id}/keepalive`,
      body: { persistentKeepalive },
    });
  }

  async updateClientAddress({ clientId, address, addressV6 }) {
    const id = encodeURIComponent(clientId);
    return this.call({
      method: 'put',
      path: `/wireguard/client/${id}/address/`,
      body: { address, addressV6 },
    });
  }

  async getNetworkPolicyOptions() {
    return this.call({
      method: 'get',
      path: '/wireguard/network-policy-options',
    });
  }

  async updateClientNetworkPolicy({ clientId, policy, expectedUpdatedAt }) {
    const id = encodeURIComponent(clientId);
    return this.call({
      method: 'put',
      path: `/wireguard/client/${id}/network-policy`,
      body: { policy, expectedUpdatedAt },
    });
  }

  async restoreConfiguration(file) {
    return this.call({
      method: 'put',
      path: '/wireguard/restore',
      body: { file },
    });
  }

  async addPortForward({
    clientId, proto, extPort, intPort,
  }) {
    const id = encodeURIComponent(clientId);
    return this.call({
      method: 'post',
      path: `/wireguard/client/${id}/port-forward`,
      body: { proto, extPort, intPort },
    });
  }

  async autoAssignPortForward({
    clientId, proto, intPort, rangeStart, rangeEnd,
  }) {
    const id = encodeURIComponent(clientId);
    return this.call({
      method: 'post',
      path: `/wireguard/client/${id}/port-forward/auto`,
      body: {
        proto,
        intPort,
        ...(rangeStart === undefined || rangeStart === null ? {} : { rangeStart }),
        ...(rangeEnd === undefined || rangeEnd === null ? {} : { rangeEnd }),
      },
    });
  }

  // Rule ids are stable across sibling edits; index-based addressing silently
  // targets the wrong rule when two editors interleave.
  async removePortForward({ clientId, ruleId }) {
    const id = encodeURIComponent(clientId);
    const rule = encodeURIComponent(ruleId);
    return this.call({
      method: 'delete',
      path: `/wireguard/client/${id}/port-forward/id/${rule}`,
    });
  }

  async updatePortForward({
    clientId, ruleId, proto, extPort, intPort,
  }) {
    const id = encodeURIComponent(clientId);
    const rule = encodeURIComponent(ruleId);
    return this.call({
      method: 'put',
      path: `/wireguard/client/${id}/port-forward/id/${rule}`,
      body: { proto, extPort, intPort },
    });
  }

  async getServerConfig() {
    return this.call({
      method: 'get',
      path: '/wireguard/server-config',
    });
  }

  async updateServerConfig(settings) {
    return this.call({
      method: 'put',
      path: '/wireguard/server-config',
      body: settings,
    });
  }

  async probePortForward({ clientId, ruleId }) {
    return this.call({
      method: 'get',
      path: `/wireguard/client/${encodeURIComponent(clientId)}/port-forward/${encodeURIComponent(ruleId)}/probe`,
    });
  }

  async getTrafficRealtime() {
    return this.call({
      method: 'get',
      path: '/traffic/realtime',
    });
  }

  async getTrafficHistory(range = '2m') {
    return this.call({
      method: 'get',
      path: `/traffic/history?range=${encodeURIComponent(range)}`,
    });
  }

  async getTrafficSummary() {
    return this.call({
      method: 'get',
      path: '/traffic/summary',
    });
  }

  async getUsers() {
    return this.call({
      method: 'get',
      path: '/wireguard/users',
    });
  }

  async createUser({ name, canCreate }) {
    return this.call({
      method: 'post',
      path: '/wireguard/users',
      body: { name, canCreate },
    });
  }

  async updateUser({ userId, name, canCreate }) {
    return this.call({
      method: 'put',
      path: `/wireguard/users/${encodeURIComponent(userId)}`,
      body: { name, canCreate },
    });
  }

  async deleteUser({ userId }) {
    return this.call({
      method: 'delete',
      path: `/wireguard/users/${encodeURIComponent(userId)}`,
    });
  }

  async rotateUserCode({ userId }) {
    return this.call({
      method: 'post',
      path: `/wireguard/users/${encodeURIComponent(userId)}/code`,
    });
  }

  async setClientOwner({ clientId, userId }) {
    return this.call({
      method: 'put',
      path: `/wireguard/client/${encodeURIComponent(clientId)}/owner`,
      body: { userId },
    });
  }

}
