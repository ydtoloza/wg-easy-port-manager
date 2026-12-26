/* eslint-env jest */

'use strict';

jest.mock('node:fs/promises');
const fs = require('node:fs/promises');
const Util = require('./Util');

const HEADER = '  sl  local_address rem_address   st tx_queue rx_queue\n';

describe('Util.listeningPorts', () => {
  it('lists sockets reachable from outside and ignores loopback and established ones', async () => {
    const tables = {
      tcp: '   0: 00000000:573F 00000000:0000 0A 0\n' // 0.0.0.0:22335 LISTEN
        + '   1: 0100007F:0CEA 00000000:0000 0A 0\n' // 127.0.0.1:3306 LISTEN
        + '   2: 0A0A0A0A:9C40 08080808:01BB 01 0\n', // established
      tcp6: '   0: 00000000000000000000000000000000:CA6D 00000000000000000000000000000000:0000 0A 0\n' // [::]:51821
        + '   1: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 0\n' // [::1]:80
        + '   2: 0000000000000000FFFF00000100007F:1F90 00000000000000000000000000000000:0000 0A 0\n', // ::ffff:127.0.0.1
      udp: '   0: 00000000:14E9 00000000:0000 07 0\n', // 0.0.0.0:5353
    };
    fs.readFile.mockImplementation(async (file) => {
      const table = file.split('/').pop();
      if (!tables[table]) throw new Error('ENOENT');
      return HEADER + tables[table];
    });
    const ports = await Util.listeningPorts();
    expect([...ports.tcp].sort()).toEqual([22335, 51821]);
    expect([...ports.udp]).toEqual([5353]);
  });
});
