const cp = require('child_process');
function compress(file) {
  return cp.execFileSync('gzip', ['-k', file]);
}
