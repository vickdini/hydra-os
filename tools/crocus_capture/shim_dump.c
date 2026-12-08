
/* 14-R: dump every execbuffer's batch so Hydra's checker can replay it.
 * HYDRA_BATCH_DUMP=/path/prefix -> /path/prefix.<pid>; records of
 * u32 'HYBA', u32 dword count, u32 exec flags (low 32), u32 batch_start_offset, dwords. */
static int
i915_ioctl_execbuffer2_dump(int fd, unsigned long request, void *arg)
{
   struct drm_i915_gem_execbuffer2 *eb = arg;
   const char *prefix = getenv("HYDRA_BATCH_DUMP");
   if (!prefix || !eb->buffer_count)
      return 0;
   struct drm_i915_gem_exec_object2 *objs =
      (struct drm_i915_gem_exec_object2 *)(uintptr_t)eb->buffers_ptr;
   uint32_t idx = (eb->flags & I915_EXEC_BATCH_FIRST) ? 0 : eb->buffer_count - 1;
   struct shim_fd *shim_fd = drm_shim_fd_lookup(fd);
   struct shim_bo *bo = drm_shim_bo_lookup(shim_fd, objs[idx].handle);
   if (!bo)
      return 0;
   if (!bo->map)
      bo->map = drm_shim_mmap(shim_fd, bo->size, PROT_READ | PROT_WRITE, MAP_SHARED, -1,
                              drm_shim_bo_get_mmap_offset(shim_fd, bo));
   uint32_t start = eb->batch_start_offset;
   uint32_t len = eb->batch_len ? eb->batch_len : bo->size - start;
   if (start + len <= bo->size && bo->map != MAP_FAILED) {
      char path[512];
      snprintf(path, sizeof(path), "%s.%d", prefix, (int)getpid());
      FILE *f = fopen(path, "ab");
      if (f) {
         uint32_t hdr[4] = { 0x41425948, len / 4, (uint32_t)eb->flags, start };
         fwrite(hdr, 4, 4, f);
         fwrite((char *)bo->map + start, 4, len / 4, f);
         fclose(f);
      }
   }
   /* no drm_shim_bo_put: the shim counts one below the references (see gem_mmap) */
   return 0;
}
