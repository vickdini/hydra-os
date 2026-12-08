
/* 14-R: PRIME export/import for the no-op shim (GBM, EGL dma-buf import). An exported buffer
 * is a memfd sized like the bo (crocus seeks to the end for the size), found again by inode. */
#include <sys/stat.h>
#define HYDRA_PRIME_MAX 256
static struct { ino_t ino; struct shim_bo *bo; } hydra_prime[HYDRA_PRIME_MAX];

static int
drm_shim_ioctl_prime_handle_to_fd(int fd, unsigned long request, void *arg)
{
   struct drm_prime_handle *ph = arg;
   struct shim_fd *shim_fd = drm_shim_fd_lookup(fd);
   struct shim_bo *bo = drm_shim_bo_lookup(shim_fd, ph->handle);
   if (!bo)
      return -EINVAL;
   int mfd = memfd_create("shim-prime", MFD_CLOEXEC);
   if (mfd < 0 || ftruncate(mfd, bo->size) < 0)
      return -ENOMEM;
   struct stat st;
   fstat(mfd, &st);
   for (int i = 0; i < HYDRA_PRIME_MAX; i++)
      if (!hydra_prime[i].bo) {
         hydra_prime[i].ino = st.st_ino;
         hydra_prime[i].bo = bo; /* keeps the lookup's reference */
         ph->fd = mfd;
         return 0;
      }
   close(mfd);
   return -ENOMEM;
}

static int
drm_shim_ioctl_prime_fd_to_handle(int fd, unsigned long request, void *arg)
{
   struct drm_prime_handle *ph = arg;
   struct shim_fd *shim_fd = drm_shim_fd_lookup(fd);
   struct stat st;
   if (fstat(ph->fd, &st) < 0)
      return -EINVAL;
   for (int i = 0; i < HYDRA_PRIME_MAX; i++)
      if (hydra_prime[i].bo && hydra_prime[i].ino == st.st_ino) {
         ph->handle = drm_shim_bo_get_handle(shim_fd, hydra_prime[i].bo);
         return 0;
      }
   return -EINVAL;
}
