#include "stdinc.h"
#include "modules.h"
#include "client.h"
#include "channel.h"
#include "chmode.h"

static const char description[] = "Adds channel mode +D for delayed joins";

static void
chm_delayjoin(struct Client *source_p, struct Channel *chptr,
              int alevel, const char *arg, int *errors,
              int dir, char c, long mode_type)
{
	unsigned int previous = chptr->mode.mode;
	chm_simple(source_p, chptr, alevel, arg, errors, dir, c, mode_type);
	if ((previous & mode_type) && !(chptr->mode.mode & mode_type))
		delayjoin_reveal_all(chptr);
}

static int
_modinit(void)
{
	delayjoin_mode = cflag_add('D', chm_delayjoin);
	return delayjoin_mode ? 0 : -1;
}

static void
_moddeinit(void)
{
	rb_dlink_node *ptr;
	RB_DLINK_FOREACH(ptr, global_channel_list.head)
		delayjoin_reveal_all(ptr->data);
	cflag_orphan('D');
	delayjoin_mode = 0;
}

DECLARE_MODULE_AV2(chm_delayjoin, _modinit, _moddeinit, NULL, NULL, NULL, NULL, NULL, description);
