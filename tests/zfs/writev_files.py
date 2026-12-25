# w27-f: tests/zfs/writev_vm.sh writes these files (sha256 in /var/tmp/wv/sums) with an fsync each
import os, hashlib, random
random.seed(7)
d = '/var/tmp/wv'
os.makedirs(d, exist_ok=True)
o = open(d + '/sums', 'w')
for i in range(300):
    b = os.urandom(random.randint(1, 200) * 1024)
    f = open(d + '/f%d' % i, 'wb'); f.write(b); f.flush(); os.fsync(f.fileno()); f.close()
    o.write('%s  %s/f%d\n' % (hashlib.sha256(b).hexdigest(), d, i))
o.close(); os.sync(); print('WV-WRITTEN')
