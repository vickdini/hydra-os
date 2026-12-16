# Written by Hydra (wave 17, group 17-B): file views (Dolphin, file dialogs) follow changes on
# USB sticks. KDE watches a folder on a network or FUSE mount by polling its time every 5 s,
# and a FAT folder's time does not change when files come and go: the view never refreshed.
# A stick is a FUSE mount (fusefat) in Hydra, and Hydra's file server sends inotify events for
# FUSE mounts: KDE uses inotify there too. startplasma sources this for the whole session.
export KDIRWATCH_NFSMETHOD=INotify
