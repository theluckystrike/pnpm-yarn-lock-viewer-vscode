'use strict';
module.exports = {
  prefix: 'zovoLockview',
  triesKey: 'zovoLockview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditLockfile', title: 'Audit lockfile integrity & duplicates', command: 'zovoLockview.auditLockfile' },
    { id: 'diffLockfiles', title: 'Compare two lockfiles', command: 'zovoLockview.diffLockfiles' },
    { id: 'exportPackageInventory', title: 'Export package & license inventory', command: 'zovoLockview.exportPackageInventory' },
  ],
};
