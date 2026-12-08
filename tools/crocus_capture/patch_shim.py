# Patches Mesa 26.0.8's Intel no-op drm-shim for crocus batch capture (14-R):
# execbuffer dumps (shim_dump.c) and PRIME export/import (shim_prime.c, needed by GBM).
# usage: python3 patch_shim.py MESA_SRC_DIR
import os, sys
src, here = sys.argv[1], os.path.dirname(os.path.abspath(__file__))
read = lambda p: open(p).read()

p = os.path.join(src, 'src/intel/tools/intel_noop_drm_shim.c')
s = read(p)
if 'i915_ioctl_execbuffer2_dump' not in s:
    s = s.replace('#define DRM_I915_LAST', read(os.path.join(here, 'shim_dump.c')) + '\n#define DRM_I915_LAST', 1)
    s = s.replace('[DRM_I915_GEM_EXECBUFFER2] = i915_ioctl_noop,',
                  '[DRM_I915_GEM_EXECBUFFER2] = i915_ioctl_execbuffer2_dump,', 1)
    open(p, 'w').write(s)
assert 'execbuffer2_dump,' in read(p)

p = os.path.join(src, 'src/drm-shim/device.c')
s = read(p)
if 'hydra_prime' not in s:
    s = s.replace('ioctl_fn_t core_ioctls[] = {', read(os.path.join(here, 'shim_prime.c')) + '\nioctl_fn_t core_ioctls[] = {', 1)
    s = s.replace('   [_IOC_NR(DRM_IOCTL_GEM_CLOSE)] = drm_shim_ioctl_gem_close,',
                  '   [_IOC_NR(DRM_IOCTL_GEM_CLOSE)] = drm_shim_ioctl_gem_close,\n'
                  '   [_IOC_NR(DRM_IOCTL_PRIME_HANDLE_TO_FD)] = drm_shim_ioctl_prime_handle_to_fd,\n'
                  '   [_IOC_NR(DRM_IOCTL_PRIME_FD_TO_HANDLE)] = drm_shim_ioctl_prime_fd_to_handle,', 1)
    s = s.replace('   case DRM_CAP_PRIME:\n',
                  '   case DRM_CAP_PRIME:\n      gc->value = DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT;\n      return 0;\n', 1)
    open(p, 'w').write(s)
assert 'prime_fd_to_handle,' in read(p)
print('shim patched')
