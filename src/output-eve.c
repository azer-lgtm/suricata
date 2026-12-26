/* Copyright (C) 2024 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

#include "suricata-common.h"
#include "output-eve.h"
#include "util-debug.h"
#include "rust.h"

typedef struct EveUserCallback_ {
    SCEveUserCallbackFn Callback;
    void *user;
    struct EveUserCallback_ *next;
} EveUserCallback;

static EveUserCallback *eve_user_callbacks = NULL;

static TAILQ_HEAD(, SCEveFileType_) output_types = TAILQ_HEAD_INITIALIZER(output_types);

bool SCEveRegisterCallback(SCEveUserCallbackFn fn, void *user)
{
    EveUserCallback *cb = SCCalloc(1, sizeof(*cb));
    if (cb == NULL) {
        return false;
    }
    cb->Callback = fn;
    cb->user = user;
    if (eve_user_callbacks == NULL) {
        eve_user_callbacks = cb;
    } else {
        EveUserCallback *current = eve_user_callbacks;
        while (current->next != NULL) {
            current = current->next;
        }
        current->next = cb;
    }
    return true;
}

void SCEveRunCallbacks(ThreadVars *tv, const Packet *p, Flow *f, SCJsonBuilder *jb)
{
    EveUserCallback *cb = eve_user_callbacks;
    while (cb != NULL) {
        cb->Callback(tv, p, f, jb, cb->user);
        cb = cb->next;
    }
}

static bool IsBuiltinTypeName(const char *name)
{
    const char *builtin[] = {
        "regular",
        "unix_dgram",
        "unix_stream",
        "redis",
        NULL,
    };
    for (int i = 0;; i++) {
        if (builtin[i] == NULL) {
            break;
        }
        if (strcmp(builtin[i], name) == 0) {
            return true;
        }
    }
    return false;
}

SCEveFileType *SCEveFindFileType(const char *name)
{
    SCEveFileType *plugin = NULL;
    TAILQ_FOREACH (plugin, &output_types, entries) {
        if (strcmp(name, plugin->name) == 0) {
            return plugin;
        }
    }
    return NULL;
}

/**
 * \brief Register an Eve file type.
 *
 * \retval true if registered successfully, false if the file type name
 *      conflicts with a built-in or previously registered
 *      file type.
 */
bool SCRegisterEveFileType(SCEveFileType *plugin)
{
    /* First check that the name doesn't conflict with a built-in filetype. */
    if (IsBuiltinTypeName(plugin->name)) {
        SCLogError("Eve file type name conflicts with built-in type: %s", plugin->name);
        return false;
    }

    /* Now check against previously registered file types. */
    SCEveFileType *existing = NULL;
    TAILQ_FOREACH (existing, &output_types, entries) {
        if (strcmp(existing->name, plugin->name) == 0) {
            SCLogError("Eve file type name conflicts with previously registered type: %s",
                    plugin->name);
            return false;
        }
    }

    SCLogDebug("Registering EVE file type plugin %s", plugin->name);
    TAILQ_INSERT_TAIL(&output_types, plugin, entries);
    return true;
}

#ifdef UNITTESTS
#include "output-json.h"
#include "util-unittest.h"

/** \brief Count calls to a test EVE plugin. */
static void CountEveCallback(
        ThreadVars *tv, const Packet *p, Flow *f, SCJsonBuilder *jb, void *user)
{
    (*(unsigned int *)user)++;
}

/** \brief Only active EVE instances should invoke plugin callbacks. */
static int EveReloadCallbackTest(void)
{
    LogFileCtx *file = LogFileNewCtx();
    FAIL_IF_NULL(file);
    SCMutexInit(&file->fp_mutex, NULL);
    file->reloadable = true;
    OutputJsonThreadCtx thread = { .file_ctx = file, .buffer = MemBufferCreateNew(256) };
    FAIL_IF_NULL(thread.buffer);
    SCJsonBuilder *first = SCJbNewObject();
    SCJsonBuilder *second = SCJbNewObject();
    FAIL_IF_NULL(first);
    FAIL_IF_NULL(second);

    FILE *stream = tmpfile();
    FAIL_IF_NULL(stream);
    unsigned int calls = 0;
    EveUserCallback counter = { .Callback = CountEveCallback, .user = &calls };
    EveUserCallback *saved = eve_user_callbacks;
    eve_user_callbacks = &counter;
    OutputJsonBuilderBuffer(NULL, NULL, NULL, first, &thread);
    const unsigned int dormant_calls = calls;
    file->fp = stream;
    file->enabled = true;
    OutputJsonBuilderBuffer(NULL, NULL, NULL, second, &thread);
    eve_user_callbacks = saved;

    SCJbFree(first);
    SCJbFree(second);
    MemBufferFree(thread.buffer);
    LogFileFreeCtx(file);
    FAIL_IF_NOT(dormant_calls == 0);
    FAIL_IF_NOT(calls == 1);
    PASS;
}

/** \brief Register EVE callback tests. */
void SCEveRegisterTests(void)
{
    UtRegisterTest("EveReloadCallbackTest", EveReloadCallbackTest);
}
#endif
