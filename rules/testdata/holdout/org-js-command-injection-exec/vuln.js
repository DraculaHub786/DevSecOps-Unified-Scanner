const cp = require('child_process');
function compress(file) {
  return cp.execSync(`gzip -k ${file}`);
}
