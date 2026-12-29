/* hostap-peer: what hostapd's authenticator calls outside the files it is built from
 * (wave 29, 29-W; GPL-3.0-only, Hydra's). */
#include "utils/includes.h"
#include "utils/common.h"
#include "utils/eloop.h"

/* random.c's entropy file socket: not used (os_get_random reads /dev/urandom) */
int eloop_register_read_sock(int sock, eloop_sock_handler handler,
			     void *eloop_data, void *user_data)
{
	return -1;
}

void eloop_unregister_read_sock(int sock)
{
}
