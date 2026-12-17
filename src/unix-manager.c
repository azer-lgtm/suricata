/* Copyright (C) 2013-2018 Open Information Security Foundation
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

/**
 * \file
 *
 * \author Eric Leblond <eric@regit.org>
 */

#if defined(_WIN32) && !defined(_WIN32_WINNT)
#define _WIN32_WINNT 0x0601
#endif

#include "suricata-common.h"
#include "unix-manager.h"
#include "threads.h"
#include "detect-engine.h"
#include "tm-threads.h"
#include "runmodes.h"
#include "conf.h"
#include "runmode-unix-socket.h"

#include "output-json-stats.h"

#include "util-conf.h"
#include "util-privs.h"
#include "util-debug.h"
#include "util-device-private.h"
#include "util-ebpf.h"
#include "util-signal.h"
#include "util-buffer.h"
#include "util-path.h"
#include "util-profiling.h"

#ifdef HAVE_COMMAND_TRANSPORT
#ifdef OS_WIN32
#include <sddl.h>
#include "win32-service.h"
#else
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/types.h>
#endif

#include "output.h"
#include "output-json.h"

// MSG_NOSIGNAL does not exists on OS X
#ifdef OS_DARWIN
# ifndef MSG_NOSIGNAL
#   define MSG_NOSIGNAL SO_NOSIGPIPE
# endif
#endif

#define SOCKET_PATH LOCAL_STATE_DIR "/run/suricata/"
#define SOCKET_FILENAME "suricata-command.socket"
#define SOCKET_TARGET SOCKET_PATH SOCKET_FILENAME

#ifdef OS_WIN32
#define PIPE_PREFIX "\\\\.\\pipe\\"
#define PIPE_TARGET PIPE_PREFIX "suricata-command"
#define COMMAND_PIPE_INSTANCES 16

enum CommandPipeOperation {
    PIPE_ACCEPTING,
    PIPE_READING,
    PIPE_WRITING,
};
#endif

SCCtrlCondT unix_manager_ctrl_cond;
SCCtrlMutex unix_manager_ctrl_mutex;

#define MAX_FAILED_RULES   20

typedef struct Command_ {
    char *name;
    TmEcode (*Func)(json_t *, json_t *, void *);
    void *data;
    int flags;
    TAILQ_ENTRY(Command_) next;
} Command;

typedef struct Task_ {
    TmEcode (*Func)(void *);
    void *data;
    TAILQ_ENTRY(Task_) next;
} Task;

#define CLIENT_BUFFER_SIZE 4096
typedef struct UnixClient_ {
#ifdef OS_WIN32
    HANDLE pipe;
    OVERLAPPED io;
    enum CommandPipeOperation operation;
    bool already_connected;
    char input[CLIENT_BUFFER_SIZE];
    DWORD input_size;
    DWORD output_offset;
#else
    int fd;
#endif
    MemBuffer *mbuf; /**< buffer for response construction */
    int version;
    TAILQ_ENTRY(UnixClient_) next;
} UnixClient;

typedef struct UnixCommand_ {
    time_t start_timestamp;
#ifdef OS_WIN32
    UnixClient *pipes[COMMAND_PIPE_INSTANCES];
    const SCConfNode *allowed_commands;
    DWORD caller_sid[SECURITY_MAX_SID_SIZE / sizeof(DWORD)];
#else
    int socket;
    struct sockaddr_un client_addr;
    int select_max;
    char sockettarget[PATH_MAX];
    TAILQ_HEAD(, UnixClient_) clients;
#endif
    TAILQ_HEAD(, Command_) commands;
    TAILQ_HEAD(, Task_) tasks;
} UnixCommand;

#ifndef OS_WIN32
/**
 * \brief Create a command unix socket on system
 *
 * \retval 0 in case of error, 1 in case of success
 */
static int UnixNew(UnixCommand * this)
{
    struct sockaddr_un addr;
    socklen_t len;
    int ret;
    int on = 1;
    char sockettarget[PATH_MAX];
    const char *socketname;

    this->socket = -1;
    this->select_max = 0;

    TAILQ_INIT(&this->clients);

    int check_dir = 0;
    if (SCConfGetNonNull("unix-command.filename", &socketname) == 1) {
        if (PathIsAbsolute(socketname)) {
            strlcpy(sockettarget, socketname, sizeof(sockettarget));
        } else {
            snprintf(sockettarget, sizeof(sockettarget), "%s/%s",
                    SOCKET_PATH, socketname);
            check_dir = 1;
        }
    } else {
        strlcpy(sockettarget, SOCKET_TARGET, sizeof(sockettarget));
        check_dir = 1;
    }

    /* Remember the socket path so it can be removed again on shutdown */
    strlcpy(this->sockettarget, sockettarget, sizeof(this->sockettarget));

    SCLogInfo("unix socket '%s'", sockettarget);

    if (check_dir) {
        struct stat stat_buf;
        /* coverity[toctou] */
        if (stat(SOCKET_PATH, &stat_buf) != 0) {
            /* coverity[toctou] */
            ret = SCMkDir(SOCKET_PATH, S_IRWXU|S_IXGRP|S_IRGRP);
            if (ret != 0) {
                int err = errno;
                if (err != EEXIST) {
                    SCLogError(
                            "failed to create socket directory %s: %s", SOCKET_PATH, strerror(err));
                    return 0;
                }
            } else {
                SCLogInfo("created socket directory %s", SOCKET_PATH);
            }
        }
    }

    /* Remove socket file */
    (void) unlink(sockettarget);

    /* set address */
    addr.sun_family = AF_UNIX;
    strlcpy(addr.sun_path, sockettarget, sizeof(addr.sun_path));
    addr.sun_path[sizeof(addr.sun_path) - 1] = 0;
    len = (socklen_t)(strlen(addr.sun_path) + sizeof(addr.sun_family) + 1);

    /* create socket */
    this->socket = socket(AF_UNIX, SOCK_STREAM, 0);
    if (this->socket == -1) {
        SCLogWarning(
                "Unix Socket: unable to create UNIX socket %s: %s", addr.sun_path, strerror(errno));
        return 0;
    }
    this->select_max = this->socket + 1;

    /* set reuse option */
    ret = setsockopt(this->socket, SOL_SOCKET, SO_REUSEADDR,
                     (char *) &on, sizeof(on));
    if ( ret != 0 ) {
        SCLogWarning("Cannot set sockets options: %s.", strerror(errno));
    }

    /* bind socket */
    ret = bind(this->socket, (struct sockaddr *) &addr, len);
    if (ret == -1) {
        SCLogWarning("Unix socket: UNIX socket bind(%s) error: %s", sockettarget, strerror(errno));
        return 0;
    }

#if !(defined OS_FREEBSD || defined __OpenBSD__)
    /* Set file mode: will not fully work on most system, the group
     * permission is not changed on some Linux. *BSD won't do the
     * chmod: it returns EINVAL when calling chmod on sockets. */
    ret = chmod(sockettarget, S_IRUSR|S_IWUSR|S_IRGRP|S_IWGRP);
    if (ret == -1) {
        int err = errno;
        SCLogWarning("Unable to change permission on socket: %s (%d)", strerror(err), err);
    }
#endif

    /* listen */
    if (listen(this->socket, 1) == -1) {
        SCLogWarning("Command server: UNIX socket listen() error: %s", strerror(errno));
        return 0;
    }
    return 1;
}

static void UnixCommandSetMaxFD(UnixCommand *this)
{
    UnixClient *item;

    if (this == NULL) {
        SCLogError("Unix command is NULL, warn devel");
        return;
    }

    this->select_max = this->socket + 1;
    TAILQ_FOREACH(item, &this->clients, next) {
        if (item->fd >= this->select_max) {
            this->select_max = item->fd + 1;
        }
    }
}
#endif

static UnixClient *UnixClientAlloc(void)
{
    UnixClient *uclient = SCCalloc(1, sizeof(UnixClient));
    if (unlikely(uclient == NULL)) {
        SCLogError("Can't allocate new client");
        return NULL;
    }
    uclient->mbuf = MemBufferCreateNew(CLIENT_BUFFER_SIZE);
    if (uclient->mbuf == NULL) {
        SCLogError("Can't allocate new client send buffer");
        SCFree(uclient);
        return NULL;
    }
    return uclient;
}

static void UnixClientFree(UnixClient *c)
{
    if (c != NULL) {
        MemBufferFree(c->mbuf);
        SCFree(c);
    }
}

#ifndef OS_WIN32
/**
 * \brief Close the unix socket
 */
static void UnixCommandClose(UnixCommand  *this, int fd)
{
    UnixClient *item;
    UnixClient *safe = NULL;
    int found = 0;

    TAILQ_FOREACH_SAFE (item, &this->clients, next, safe) {
        if (item->fd == fd) {
            found = 1;
            break;
        }
    }

    if (found == 0) {
        SCLogError("No fd found in client list");
        return;
    }

    TAILQ_REMOVE(&this->clients, item, next);

    close(item->fd);
    UnixCommandSetMaxFD(this);
    UnixClientFree(item);
}
#endif

#ifdef OS_WIN32
static bool PipeWrite(UnixClient *client);
#endif

#define UNIX_PROTO_VERSION_LENGTH 200
#define UNIX_PROTO_VERSION_V1 "0.1"
#define UNIX_PROTO_V1 1
#define UNIX_PROTO_VERSION "0.2"
#define UNIX_PROTO_V2 2

static int UnixCommandSendJSONToClient(UnixClient *client, json_t *js)
{
    MemBufferReset(client->mbuf);

    OutputJSONMemBufferWrapper wrapper = {
        .buffer = &client->mbuf,
        .expand_by = CLIENT_BUFFER_SIZE
    };

    int r = json_dump_callback(js, OutputJSONMemBufferCallback, &wrapper,
            JSON_PRESERVE_ORDER|JSON_COMPACT|JSON_ENSURE_ASCII|
            JSON_ESCAPE_SLASH);
    if (r != 0) {
        SCLogWarning("unable to serialize JSON object");
        return -1;
    }

    if (client->version > UNIX_PROTO_V1) {
        if (MEMBUFFER_OFFSET(client->mbuf) + 1 >= MEMBUFFER_SIZE(client->mbuf)) {
            MemBufferExpand(&client->mbuf, 1);
        }
        MemBufferWriteString(client->mbuf, "\n");
    }

#ifdef OS_WIN32
    client->output_offset = 0;
    return PipeWrite(client) ? 0 : -1;
#else
    if (send(client->fd, (const char *)MEMBUFFER_BUFFER(client->mbuf),
                MEMBUFFER_OFFSET(client->mbuf), MSG_NOSIGNAL) == -1)
    {
        SCLogWarning("unable to send block of size "
                     "%" PRIuMAX ": %s",
                (uintmax_t)MEMBUFFER_OFFSET(client->mbuf), strerror(errno));
        return -1;
    }

    SCLogDebug("sent message of size %"PRIuMAX" to client socket %d",
            (uintmax_t)MEMBUFFER_OFFSET(client->mbuf), client->fd);
    return 0;
#endif
}

static bool UnixCommandHandshake(UnixClient *client, const char *input, bool legacy)
{
    json_error_t error;
    json_t *request = json_loads(input, 0, &error);
    if (request == NULL) {
        SCLogInfo("Invalid handshake at line %d: %s", error.line, error.text);
        return false;
    }

    const char *version = json_string_value(json_object_get(request, "version"));
    if (version != NULL && strcmp(version, UNIX_PROTO_VERSION) == 0) {
        client->version = UNIX_PROTO_V2;
    } else if (legacy && version != NULL && strcmp(version, UNIX_PROTO_VERSION_V1) == 0) {
        client->version = UNIX_PROTO_V1;
    } else {
        SCLogInfo("Invalid command protocol version");
        json_decref(request);
        return false;
    }
    json_decref(request);

    json_t *reply = json_pack("{s:s}", "return", "OK");
    if (reply == NULL)
        return false;
    const bool success = UnixCommandSendJSONToClient(client, reply) == 0;
    json_decref(reply);
    return success;
}

#ifndef OS_WIN32
static int UnixCommandAccept(UnixCommand *this)
{
    socklen_t len = sizeof(this->client_addr);
    int fd = accept(this->socket, (struct sockaddr *)&this->client_addr, &len);
    if (fd < 0) {
        SCLogInfo("Unix socket: accept() error: %s", strerror(errno));
        return 0;
    }

    char buffer[UNIX_PROTO_VERSION_LENGTH + 1];
    const ssize_t count = recv(fd, buffer, sizeof(buffer) - 1, 0);
    if (count <= 0 || count >= (ssize_t)(sizeof(buffer) - 1)) {
        close(fd);
        return 0;
    }
    buffer[count] = '\0';

    UnixClient *client = UnixClientAlloc();
    if (client == NULL) {
        close(fd);
        return 0;
    }
    client->fd = fd;
    if (!UnixCommandHandshake(client, buffer, true)) {
        close(fd);
        UnixClientFree(client);
        return 0;
    }

    TAILQ_INSERT_TAIL(&this->clients, client, next);
    UnixCommandSetMaxFD(this);
    return 1;
}
#endif


static int UnixCommandBackgroundTasks(UnixCommand* this)
{
    int ret = 1;
    Task *ltask;

    TAILQ_FOREACH(ltask, &this->tasks, next) {
        int fret = ltask->Func(ltask->data);
        if (fret != TM_ECODE_OK) {
            ret = 0;
        }
    }
    return ret;
}

static bool UnixCommandAllowed(const UnixCommand *command, const char *name)
{
#ifdef OS_WIN32
    if (command->allowed_commands != NULL && strcmp(name, "command-list") != 0) {
        const SCConfNode *entry;
        TAILQ_FOREACH (entry, &command->allowed_commands->head, next) {
            if (strcmp(entry->val, name) == 0)
                return true;
        }
        return false;
    }
#endif
    return true;
}

/**
 * \brief Command dispatcher
 *
 * \param this a UnixCommand:: structure
 * \param command a string containing a json formatted
 * command
 *
 * \retval 0 in case of error, 1 in case of success
 */
static bool UnixCommandExecute(UnixCommand *this, const char *command, UnixClient *client)
{
    int ret = 1;
    json_error_t error;
    json_t *jsoncmd = NULL;
    json_t *cmd = NULL;
    json_t *server_msg = json_object();
    const char * value;
    int found = 0;
    Command *lcmd;

    if (server_msg == NULL) {
        return 0;
    }

    jsoncmd = json_loads(command, 0, &error);
    if (jsoncmd == NULL) {
        SCLogInfo("Invalid command, error on line %d: %s\n", error.line, error.text);
        goto error;
    }

    cmd = json_object_get(jsoncmd, "command");
    if(!json_is_string(cmd)) {
        SCLogInfo("error: command is not a string");
        goto error_cmd;
    }
    value = json_string_value(cmd);

    TAILQ_FOREACH(lcmd, &this->commands, next) {
        if (!strcmp(value, lcmd->name) && UnixCommandAllowed(this, value)) {
            int fret = TM_ECODE_OK;
            found = 1;
            if (lcmd->flags & UNIX_CMD_TAKE_ARGS) {
                cmd = json_object_get(jsoncmd, "arguments");
                if(!json_is_object(cmd)) {
                    SCLogInfo("error: argument is not an object");
                    goto error_cmd;
                }
            }
            fret = lcmd->Func(cmd, server_msg, lcmd->data);
            if (fret != TM_ECODE_OK) {
                ret = 0;
            }
            break;
        }
    }

    if (found == 0) {
        json_object_set_new(server_msg, "message", json_string("Unknown command"));
        ret = 0;
    }

    switch (ret) {
        case 0:
            json_object_set_new(server_msg, "return", json_string("NOK"));
            break;
        case 1:
            json_object_set_new(server_msg, "return", json_string("OK"));
            break;
    }

    if (UnixCommandSendJSONToClient(client, server_msg) != 0) {
        goto error_cmd;
    }

    json_decref(jsoncmd);
    json_decref(server_msg);
    return true;

error_cmd:
    json_decref(jsoncmd);
error:
    json_decref(server_msg);
    return false;
}

#ifndef OS_WIN32
static void UnixCommandRun(UnixCommand * this, UnixClient *client)
{
    char buffer[4096];
    ssize_t ret;
    if (client->version <= UNIX_PROTO_V1) {
        ret = recv(client->fd, buffer, sizeof(buffer) - 1, 0);
        if (ret <= 0) {
            if (ret == 0) {
                SCLogDebug("Unix socket: lost connection with client");
            } else {
                SCLogError("Unix socket: error on recv() from client: %s", strerror(errno));
            }
            UnixCommandClose(this, client->fd);
            return;
        }
        if (ret >= (int)(sizeof(buffer)-1)) {
            SCLogError("Command server: client command is too long, "
                       "disconnect him.");
            UnixCommandClose(this, client->fd);
            return;
        }
        buffer[ret] = 0;
    } else {
        int try = 0;
        int offset = 0;
        int cmd_over = 0;
        ret = recv(client->fd, buffer + offset, sizeof(buffer) - offset - 1, 0);
        do {
            if (ret <= 0) {
                if (ret == 0) {
                    SCLogDebug("Unix socket: lost connection with client");
                } else {
                    SCLogError("Unix socket: error on recv() from client: %s", strerror(errno));
                }
                UnixCommandClose(this, client->fd);
                return;
            }
            if (ret >= (int)(sizeof(buffer)- offset - 1)) {
                SCLogInfo("Command server: client command is too long, "
                        "disconnect him.");
                UnixCommandClose(this, client->fd);
                return;
            }
            if (buffer[ret - 1] == '\n') {
                buffer[ret-1] = 0;
                cmd_over = 1;
            } else {
                struct timeval tv;
                fd_set select_set;
                offset += ret;
                do {
                    FD_ZERO(&select_set);
                    FD_SET(client->fd, &select_set);
                    tv.tv_sec = 0;
                    tv.tv_usec = 200 * 1000;
                    try++;
                    ret = select(client->fd, &select_set, NULL, NULL, &tv);
                    /* catch select() error */
                    if (ret == -1) {
                        /* Signal was caught: just ignore it */
                        if (errno != EINTR) {
                            SCLogInfo("Unix socket: lost connection with client");
                            UnixCommandClose(this, client->fd);
                            return;
                        }
                    }
                } while (ret == 0 && try < 3);
                if (ret > 0) {
                    ret = recv(client->fd, buffer + offset,
                               sizeof(buffer) - offset - 1, 0);
                }
            }
        } while (try < 3 && cmd_over == 0);

        if (try == 3 && cmd_over == 0) {
            SCLogInfo("Unix socket: incomplete client message, closing connection");
            UnixCommandClose(this, client->fd);
            return;
        }
    }
    if (!UnixCommandExecute(this, buffer, client))
        UnixCommandClose(this, client->fd);
}

/**
 * \brief Select function
 *
 * \retval 0 in case of error, 1 in case of success
 */
static int UnixMain(UnixCommand * this)
{
    struct timeval tv;
    int ret;
    fd_set select_set;
    UnixClient *uclient;
    UnixClient *tclient;

    if (suricata_ctl_flags & SURICATA_STOP) {
        TAILQ_FOREACH_SAFE (uclient, &this->clients, next, tclient) {
            UnixCommandClose(this, uclient->fd);
        }
        return 1;
    }

    /* Wait activity on the socket */
    FD_ZERO(&select_set);
    FD_SET(this->socket, &select_set);
    TAILQ_FOREACH(uclient, &this->clients, next) {
        FD_SET(uclient->fd, &select_set);
    }

    tv.tv_sec = 0;
    tv.tv_usec = 200 * 1000;
    ret = select(this->select_max, &select_set, NULL, NULL, &tv);

    /* catch select() error */
    if (ret == -1) {
        /* Signal was caught: just ignore it */
        if (errno == EINTR) {
            return 1;
        }
        SCLogError("Command server: select() fatal error: %s", strerror(errno));
        return 0;
    }

    /* timeout: continue */
    if (ret == 0) {
        return 1;
    }

    TAILQ_FOREACH_SAFE(uclient, &this->clients, next, tclient) {
        if (FD_ISSET(uclient->fd, &select_set)) {
            UnixCommandRun(this, uclient);
        }
    }
    if (FD_ISSET(this->socket, &select_set)) {
        if (!UnixCommandAccept(this))
            return 1;
    }

    return 1;
}
#else
static void PipeStartOperation(UnixClient *client, enum CommandPipeOperation operation)
{
    const HANDLE event = client->io.hEvent;
    memset(&client->io, 0, sizeof(client->io));
    client->io.hEvent = event;
    ResetEvent(event);
    client->operation = operation;
}

static bool PipeOperationStarted(UnixClient *client, BOOL completed)
{
    if (completed) {
        SetEvent(client->io.hEvent);
        return true;
    }
    return GetLastError() == ERROR_IO_PENDING;
}

static bool PipeAccept(UnixClient *client)
{
    client->version = 0;
    client->input_size = 0;
    PipeStartOperation(client, PIPE_ACCEPTING);
    const BOOL connected = ConnectNamedPipe(client->pipe, &client->io);
    client->already_connected = !connected && GetLastError() == ERROR_PIPE_CONNECTED;
    return PipeOperationStarted(client, connected || client->already_connected);
}

static bool PipeWrite(UnixClient *client)
{
    const DWORD remaining = MEMBUFFER_OFFSET(client->mbuf) - client->output_offset;
    PipeStartOperation(client, PIPE_WRITING);
    return PipeOperationStarted(client,
            WriteFile(client->pipe, MEMBUFFER_BUFFER(client->mbuf) + client->output_offset,
                    remaining, NULL, &client->io));
}

static bool PipeAuthorizeClient(const UnixCommand *command, UnixClient *client)
{
    if (command->allowed_commands == NULL)
        return true;

    /* Identification-level impersonation lets us inspect the token attached
     * to the last pipe read. Run command handlers only after reverting. */
    if (!ImpersonateNamedPipeClient(client->pipe))
        return false;

    HANDLE token;
    bool allowed = false;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        union {
            TOKEN_USER alignment;
            BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
        } user;
        DWORD length;
        DWORD admin_sid[SECURITY_MAX_SID_SIZE / sizeof(DWORD)];
        DWORD admin_size = sizeof(admin_sid);
        BOOL administrator = TRUE;
        allowed = GetTokenInformation(token, TokenUser, user.bytes, sizeof(user.bytes), &length) &&
                EqualSid(((TOKEN_USER *)user.bytes)->User.Sid, (PSID)command->caller_sid) &&
                CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admin_sid, &admin_size) &&
                CheckTokenMembership(token, admin_sid, &administrator) && !administrator;
        CloseHandle(token);
    }
    if (!RevertToSelf())
        FatalError("Unable to revert command pipe client impersonation");
    return allowed;
}

static bool PipeReadFrame(UnixCommand *command, UnixClient *client)
{
    char *end = memchr(client->input, '\n', client->input_size);
    if (end != NULL) {
        const DWORD length = (DWORD)(end - client->input);
        if (memchr(client->input, '\0', length) != NULL ||
                (client->version == 0 && length >= UNIX_PROTO_VERSION_LENGTH)) {
            return false;
        }
        *end = '\0';
        const bool sent = client->version == 0
                ? (PipeAuthorizeClient(command, client) &&
                          UnixCommandHandshake(client, client->input, false))
                : UnixCommandExecute(command, client->input, client);
        client->input_size -= length + 1;
        memmove(client->input, end + 1, client->input_size);
        return sent;
    }

    if (client->input_size == sizeof(client->input) ||
            (client->version == 0 && client->input_size >= UNIX_PROTO_VERSION_LENGTH)) {
        return false;
    }
    PipeStartOperation(client, PIPE_READING);
    return PipeOperationStarted(client,
            ReadFile(client->pipe, client->input + client->input_size,
                    (DWORD)sizeof(client->input) - client->input_size, NULL, &client->io));
}

static bool PipeComplete(UnixCommand *command, UnixClient *client)
{
    DWORD count = 0;
    if (!(client->operation == PIPE_ACCEPTING && client->already_connected) &&
            !GetOverlappedResult(client->pipe, &client->io, &count, FALSE)) {
        return false;
    }

    switch (client->operation) {
        case PIPE_ACCEPTING:
            return PipeReadFrame(command, client);
        case PIPE_READING:
            if (count == 0)
                return false;
            client->input_size += count;
            return PipeReadFrame(command, client);
        case PIPE_WRITING:
            if (count == 0)
                return false;
            client->output_offset += count;
            return client->output_offset < MEMBUFFER_OFFSET(client->mbuf)
                    ? PipeWrite(client)
                    : PipeReadFrame(command, client);
    }
    return false;
}

static void PipeCloseAll(UnixCommand *command)
{
    for (size_t i = 0; i < COMMAND_PIPE_INSTANCES; i++) {
        UnixClient *client = command->pipes[i];
        if (client == NULL)
            continue;
        if (client->pipe != INVALID_HANDLE_VALUE) {
            DWORD ignored;
            /* The OVERLAPPED and buffers must outlive cancellation. */
            if (CancelIoEx(client->pipe, &client->io))
                GetOverlappedResult(client->pipe, &client->io, &ignored, TRUE);
            CloseHandle(client->pipe);
        }
        if (client->io.hEvent != NULL)
            CloseHandle(client->io.hEvent);
        UnixClientFree(client);
        command->pipes[i] = NULL;
    }
}

static bool PipeLookupServiceSid(const wchar_t *name, PSID sid)
{
    static const wchar_t prefix[] = L"NT SERVICE\\";
    wchar_t qualified[ARRAY_SIZE(prefix) + 256];
    if (wcslen(name) > ARRAY_SIZE(qualified) - ARRAY_SIZE(prefix))
        return false;
    wcscpy(qualified, prefix);
    wcscat(qualified, name);

    wchar_t domain[256];
    DWORD sid_size = SECURITY_MAX_SID_SIZE;
    DWORD domain_size = ARRAY_SIZE(domain);
    SID_NAME_USE use;
    return LookupAccountNameW(NULL, qualified, sid, &sid_size, domain, &domain_size, &use);
}

static bool PipeCallerUsesVirtualAccount(const wchar_t *name)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (scm == NULL)
        return false;

    SC_HANDLE service = OpenServiceW(scm, name, SERVICE_QUERY_CONFIG);
    bool enabled = false;
    if (service != NULL) {
        SERVICE_SID_INFO info;
        DWORD needed;
        enabled = QueryServiceConfig2W(service, SERVICE_CONFIG_SERVICE_SID_INFO,
                          (BYTE *)&info, sizeof(info), &needed) &&
                info.dwServiceSidType != SERVICE_SID_TYPE_NONE;
        if (enabled) {
            QueryServiceConfigW(service, NULL, 0, &needed);
            enabled = false;
            if (GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                QUERY_SERVICE_CONFIGW *config = SCMalloc(needed);
                if (config != NULL) {
                    if (QueryServiceConfigW(service, config, needed, &needed)) {
                        static const wchar_t prefix[] = L"NT SERVICE\\";
                        const wchar_t *account = config->lpServiceStartName;
                        enabled = account != NULL &&
                                _wcsnicmp(account, prefix, ARRAY_SIZE(prefix) - 1) == 0 &&
                                _wcsicmp(account + ARRAY_SIZE(prefix) - 1, name) == 0;
                    }
                    SCFree(config);
                }
            }
        }
        CloseServiceHandle(service);
    }
    CloseServiceHandle(scm);
    return enabled;
}

static PSECURITY_DESCRIPTOR PipeSecurityDescriptor(UnixCommand *command)
{
    const char *caller = NULL;
    const char *debug_access = NULL;
    SCConfGetNonNull("unix-command.windows-allowed-service", &caller);
    SCConfGetNonNull("unix-command.windows-debug-access", &debug_access);
    if (debug_access != NULL && !SCConfValIsTrue(debug_access) && !SCConfValIsFalse(debug_access)) {
        SCLogError("unix-command.windows-debug-access must be a boolean");
        return NULL;
    }
    PSECURITY_DESCRIPTOR descriptor = NULL;
    if (debug_access != NULL && SCConfValIsTrue(debug_access)) {
#ifdef HAVE_WINDOWS_COMMAND_DEBUG
        if (caller != NULL || SCConfGetNode("unix-command.windows-allowed-commands") != NULL) {
            SCLogError("Choose either windows-debug-access or the service-only command settings");
            return NULL;
        }
        SCLogWarning("Command pipe debug access allows LocalSystem and elevated Administrators");
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &descriptor, NULL)) {
            SCLogError("Unable to create command pipe security descriptor: %lu", GetLastError());
            return NULL;
        }
        return descriptor;
#else
        SCLogError("Windows command pipe debug access is disabled in this build");
        return NULL;
#endif
    }

    const SCConfNode *commands = SCConfGetNode("unix-command.windows-allowed-commands");
    if (commands == NULL || !SCConfNodeIsSequence(commands) || TAILQ_EMPTY(&commands->head)) {
        SCLogError("Configure a nonempty windows-allowed-commands sequence");
        return NULL;
    }
    const SCConfNode *entry;
    TAILQ_FOREACH (entry, &commands->head, next) {
        if (entry->val == NULL || entry->val[0] == '\0' || !TAILQ_EMPTY(&entry->head)) {
            SCLogError("windows-allowed-commands must contain command names");
            return NULL;
        }
    }

    const wchar_t *server_name = SCServiceGetName();
    if (server_name == NULL) {
        SCLogError("The command pipe requires a Windows service or explicit windows-debug-access");
        return NULL;
    }
    wchar_t caller_name[257];
    if (caller == NULL || caller[0] == '\0' || strpbrk(caller, "\\/") != NULL ||
            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, caller, -1,
                    caller_name, ARRAY_SIZE(caller_name)) == 0) {
        SCLogError("Set windows-allowed-service to the caller's Windows service name");
        return NULL;
    }

    DWORD server_sid[SECURITY_MAX_SID_SIZE / sizeof(DWORD)];
    BOOL server_member = FALSE;
    if (!PipeLookupServiceSid(server_name, server_sid) ||
            !CheckTokenMembership(NULL, server_sid, &server_member) || !server_member) {
        SCLogError("The Suricata process requires its own enabled Windows service SID");
        return NULL;
    }
    if (!PipeCallerUsesVirtualAccount(caller_name) ||
            !PipeLookupServiceSid(caller_name, command->caller_sid) ||
            EqualSid(server_sid, command->caller_sid)) {
        SCLogError("windows-allowed-service must name a different service running under "
                   "its own NT SERVICE account with its service SID enabled");
        return NULL;
    }

    LPWSTR server_string = NULL;
    LPWSTR caller_string = NULL;
    if (ConvertSidToStringSidW(server_sid, &server_string) &&
            ConvertSidToStringSidW(command->caller_sid, &caller_string)) {
        wchar_t acl[512];
        /* OWNER RIGHTS suppresses the owner's implicit WRITE_DAC. The server
         * needs generic read/write to create instances. The caller only needs
         * data access and the attributes that Windows checks when opening. */
        const DWORD caller_access = SYNCHRONIZE | FILE_READ_DATA | FILE_WRITE_DATA |
                FILE_READ_ATTRIBUTES;
        const int length = swprintf(acl, ARRAY_SIZE(acl),
                L"D:P(A;;RC;;;OW)(A;;GRGW;;;%ls)(A;;0x%08lx;;;%ls)",
                server_string, caller_access, caller_string);
        if (length > 0 && (size_t)length < ARRAY_SIZE(acl))
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    acl, SDDL_REVISION_1, &descriptor, NULL);
    }
    if (server_string != NULL)
        LocalFree(server_string);
    if (caller_string != NULL)
        LocalFree(caller_string);
    if (descriptor == NULL) {
        SCLogError("Unable to create service-only command pipe security descriptor");
    } else {
        command->allowed_commands = commands;
    }
    return descriptor;
}

static int PipeNew(UnixCommand *command)
{
    const char *name = PIPE_TARGET;
    if (SCConfGetNonNull("unix-command.filename", &name) != 1)
        name = PIPE_TARGET;
    if (strncasecmp(name, PIPE_PREFIX, sizeof(PIPE_PREFIX) - 1) != 0 ||
            name[sizeof(PIPE_PREFIX) - 1] == '\0' ||
            strpbrk(name + sizeof(PIPE_PREFIX) - 1, "\\/") != NULL) {
        SCLogError("unix-command.filename must be a local named pipe such as %s", PIPE_TARGET);
        return 0;
    }

    wchar_t path[256];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name, -1, path, ARRAY_SIZE(path)) == 0) {
        SCLogError("Invalid command pipe name");
        return 0;
    }
    command->allowed_commands = NULL;
    PSECURITY_DESCRIPTOR descriptor = PipeSecurityDescriptor(command);
    if (descriptor == NULL)
        return 0;

    SECURITY_ATTRIBUTES security = {
        .nLength = sizeof(security),
        .lpSecurityDescriptor = descriptor,
        .bInheritHandle = FALSE,
    };
    bool ready = true;
    for (size_t i = 0; i < COMMAND_PIPE_INSTANCES; i++) {
        UnixClient *client = UnixClientAlloc();
        if (client == NULL) {
            ready = false;
            break;
        }
        command->pipes[i] = client;
        const DWORD access = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
                (i == 0 ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
        client->pipe = CreateNamedPipeW(path, access,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                COMMAND_PIPE_INSTANCES, CLIENT_BUFFER_SIZE, CLIENT_BUFFER_SIZE, 0, &security);
        if (client->pipe == INVALID_HANDLE_VALUE ||
                (client->io.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL)) == NULL ||
                !PipeAccept(client)) {
            SCLogError("Unable to listen on command pipe %s: %lu", name, GetLastError());
            ready = false;
            break;
        }
    }
    LocalFree(descriptor);
    if (!ready) {
        PipeCloseAll(command);
        return 0;
    }
    SCLogInfo("command pipe '%s'", name);
    return 1;
}

static bool PipeValidateCommands(const UnixCommand *command)
{
    if (command->allowed_commands == NULL)
        return true;

    const SCConfNode *entry;
    TAILQ_FOREACH (entry, &command->allowed_commands->head, next) {
        const Command *registered;
        TAILQ_FOREACH (registered, &command->commands, next) {
            if (strcmp(registered->name, entry->val) == 0)
                break;
        }
        if (registered == NULL) {
            SCLogError("Unknown command in windows-allowed-commands: %s", entry->val);
            return false;
        }
    }
    return true;
}

static int PipeMain(UnixCommand *command)
{
    if (suricata_ctl_flags & SURICATA_STOP) {
        Sleep(200);
        return 1;
    }

    HANDLE events[COMMAND_PIPE_INSTANCES];
    for (size_t i = 0; i < COMMAND_PIPE_INSTANCES; i++)
        events[i] = command->pipes[i]->io.hEvent;
    const DWORD ready = WaitForMultipleObjects(ARRAY_SIZE(events), events, FALSE, 200);
    if (ready == WAIT_TIMEOUT)
        return 1;
    if (ready >= WAIT_OBJECT_0 + ARRAY_SIZE(events)) {
        SCLogError("Command pipe wait failed: %lu", GetLastError());
        return 0;
    }
    UnixClient *client = command->pipes[ready - WAIT_OBJECT_0];
    if (PipeComplete(command, client))
        return 1;

    DisconnectNamedPipe(client->pipe);
    if (!PipeAccept(client)) {
        SCLogError("Unable to accept a command pipe connection: %lu", GetLastError());
        return 0;
    }
    return 1;
}
#endif

static TmEcode UnixManagerShutdownCommand(json_t *cmd,
                                   json_t *server_msg, void *data)
{
    SCEnter();
    json_object_set_new(server_msg, "message", json_string("Closing Suricata"));
    EngineStop();
    SCReturnInt(TM_ECODE_OK);
}

static TmEcode UnixManagerVersionCommand(json_t *cmd,
                                   json_t *server_msg, void *data)
{
    SCEnter();
    json_object_set_new(server_msg, "message", json_string(GetProgramVersion()));
    SCReturnInt(TM_ECODE_OK);
}

static TmEcode UnixManagerUptimeCommand(json_t *cmd,
                                 json_t *server_msg, void *data)
{
    SCEnter();
    time_t uptime;
    UnixCommand *ucmd = (UnixCommand *)data;

    uptime = time(NULL) - ucmd->start_timestamp;
    json_object_set_new(server_msg, "message", json_integer(uptime));
    SCReturnInt(TM_ECODE_OK);
}

static TmEcode UnixManagerRunningModeCommand(json_t *cmd,
                                      json_t *server_msg, void *data)
{
    SCEnter();
    json_object_set_new(server_msg, "message", json_string(RunmodeGetActive()));
    SCReturnInt(TM_ECODE_OK);
}

static TmEcode UnixManagerCaptureModeCommand(json_t *cmd,
                                      json_t *server_msg, void *data)
{
    SCEnter();
    json_object_set_new(server_msg, "message", json_string(RunModeGetMainMode()));
    SCReturnInt(TM_ECODE_OK);
}

static TmEcode UnixManagerReloadRulesWrapper(json_t *cmd, json_t *server_msg, void *data, int do_wait)
{
    SCEnter();

    if (SuriHasSigFile()) {
        json_object_set_new(server_msg, "message",
                            json_string("Live rule reload not possible if -s "
                                        "or -S option used at runtime."));
        SCReturnInt(TM_ECODE_FAILED);
    }

    int r = DetectEngineReloadStart();

    if (r == 0 && do_wait) {
        while (!DetectEngineReloadIsIdle())
            usleep(100);
    } else {
        if (r == -1) {
            json_object_set_new(server_msg, "message", json_string("Reload already in progress"));
            SCReturnInt(TM_ECODE_FAILED);
        }
    }

    json_object_set_new(server_msg, "message", json_string("done"));
    SCReturnInt(TM_ECODE_OK);
}

static TmEcode UnixManagerReloadRules(json_t *cmd, json_t *server_msg, void *data)
{
    return UnixManagerReloadRulesWrapper(cmd, server_msg, data, 1);
}

static TmEcode UnixManagerNonBlockingReloadRules(json_t *cmd, json_t *server_msg, void *data)
{
    return UnixManagerReloadRulesWrapper(cmd, server_msg, data, 0);
}

static TmEcode UnixManagerReloadTimeCommand(json_t *cmd,
                                            json_t *server_msg, void *data)
{
    SCEnter();
    TmEcode retval;
    json_t *jdata = NULL;

    retval = OutputEngineStatsReloadTime(&jdata);
    json_object_set_new(server_msg, "message", jdata);
    SCReturnInt(retval);
}

static TmEcode UnixManagerRulesetStatsCommand(json_t *cmd,
                                              json_t *server_msg, void *data)
{
    SCEnter();
    TmEcode retval;
    json_t *jdata = NULL;

    retval = OutputEngineStatsRuleset(&jdata);
    json_object_set_new(server_msg, "message", jdata);
    SCReturnInt(retval);
}

#ifdef PROFILE_RULES
static TmEcode UnixManagerRulesetProfileCommand(json_t *cmd, json_t *server_msg, void *data)
{
    SCEnter();
    DetectEngineCtx *de_ctx = DetectEngineGetCurrent();

    json_t *js = SCProfileRuleTriggerDump(de_ctx);
    if (js == NULL) {
        json_object_set_new(server_msg, "message", json_string("NOK"));
        SCReturnInt(TM_ECODE_FAILED);
    }
    json_object_set_new(server_msg, "message", js);
    SCReturnInt(TM_ECODE_OK);
}

static TmEcode UnixManagerRulesetProfileStartCommand(json_t *cmd, json_t *server_msg, void *data)
{
    SCEnter();
    SCProfileRuleStartCollection();
    json_object_set_new(server_msg, "message", json_string("OK"));
    SCReturnInt(TM_ECODE_OK);
}

static TmEcode UnixManagerRulesetProfileStopCommand(json_t *cmd, json_t *server_msg, void *data)
{
    SCEnter();
    SCProfileRuleStopCollection();
    json_object_set_new(server_msg, "message", json_string("OK"));
    SCReturnInt(TM_ECODE_OK);
}
#endif

static TmEcode UnixManagerShowFailedRules(json_t *cmd,
                                          json_t *server_msg, void *data)
{
    SCEnter();
    int rules_cnt = 0;
    DetectEngineCtx *de_ctx = DetectEngineGetCurrent();
    if (de_ctx == NULL) {
        json_object_set_new(server_msg, "message", json_string("Unable to get info"));
        SCReturnInt(TM_ECODE_OK);
    }

    /* Since we need to deference de_ctx, we don't want to lost it. */
    DetectEngineCtx *list = de_ctx;
    json_t *js_sigs_array = json_array();

    if (js_sigs_array == NULL) {
        json_object_set_new(server_msg, "message", json_string("Unable to get info"));
        goto error;
    }
    while (list) {
        SigString *sigs_str = NULL;
        TAILQ_FOREACH(sigs_str, &list->sig_stat.failed_sigs, next) {
            json_t *jdata = json_object();
            if (jdata == NULL) {
                json_object_set_new(server_msg, "message", json_string("Unable to get the sig"));
                goto error;
            }

            json_object_set_new(jdata, "tenant_id", json_integer(list->tenant_id));
            json_object_set_new(jdata, "rule", json_string(sigs_str->sig_str));
            json_object_set_new(jdata, "filename", json_string(sigs_str->filename));
            json_object_set_new(jdata, "line", json_integer(sigs_str->line));
            if (sigs_str->sig_error) {
                json_object_set_new(jdata, "error", json_string(sigs_str->sig_error));
            }
            json_array_append_new(js_sigs_array, jdata);
            if (++rules_cnt > MAX_FAILED_RULES) {
                break;
            }
        }
        if (rules_cnt > MAX_FAILED_RULES) {
            break;
        }
        list = list->next;
    }

    json_object_set_new(server_msg, "message", js_sigs_array);
    DetectEngineDeReference(&de_ctx);
    SCReturnInt(TM_ECODE_OK);

error:
    DetectEngineDeReference(&de_ctx);
    json_object_clear(js_sigs_array);
    json_decref(js_sigs_array);
    SCReturnInt(TM_ECODE_FAILED);
}

static TmEcode UnixManagerConfGetCommand(json_t *cmd,
                                         json_t *server_msg, void *data)
{
    SCEnter();

    const char *confval = NULL;
    char *variable = NULL;

    json_t *jarg = json_object_get(cmd, "variable");
    if(!json_is_string(jarg)) {
        SCLogInfo("error: variable is not a string");
        json_object_set_new(server_msg, "message", json_string("variable is not a string"));
        SCReturnInt(TM_ECODE_FAILED);
    }

    variable = (char *)json_string_value(jarg);
    if (SCConfGetNonNull(variable, &confval) != 1) {
        json_object_set_new(server_msg, "message", json_string("Unable to get value"));
        SCReturnInt(TM_ECODE_FAILED);
    }

    if (confval) {
        json_object_set_new(server_msg, "message", json_string(confval));
        SCReturnInt(TM_ECODE_OK);
    }

    json_object_set_new(server_msg, "message", json_string("No string value"));
    SCReturnInt(TM_ECODE_FAILED);
}

static TmEcode UnixManagerListCommand(json_t *cmd,
                               json_t *answer, void *data)
{
    SCEnter();
    json_t *jdata;
    json_t *jarray;
    Command *lcmd = NULL;
    UnixCommand *gcmd = (UnixCommand *) data;
    int i = 0;

    jdata = json_object();
    if (jdata == NULL) {
        json_object_set_new(answer, "message",
                            json_string("internal error at json object creation"));
        return TM_ECODE_FAILED;
    }
    jarray = json_array();
    if (jarray == NULL) {
        json_object_set_new(answer, "message",
                            json_string("internal error at json object creation"));
        return TM_ECODE_FAILED;
    }

    TAILQ_FOREACH(lcmd, &gcmd->commands, next) {
        if (!UnixCommandAllowed(gcmd, lcmd->name))
            continue;
        json_array_append_new(jarray, json_string(lcmd->name));
        i++;
    }

    json_object_set_new(jdata, "count", json_integer(i));
    json_object_set_new(jdata, "commands", jarray);
    json_object_set_new(answer, "message", jdata);
    SCReturnInt(TM_ECODE_OK);
}

static TmEcode UnixManagerReopenLogFiles(json_t *cmd, json_t *server_msg, void *data)
{
    OutputNotifyFileRotation();
    json_object_set_new(server_msg, "message", json_string("done"));
    SCReturnInt(TM_ECODE_OK);
}

#if 0
TmEcode UnixManagerReloadRules(json_t *cmd,
                               json_t *server_msg, void *data)
{
    SCEnter();
    if (suricata_ctl_flags != 0) {
        json_object_set_new(server_msg, "message",
                            json_string("Live rule swap no longer possible."
                                        " Engine in shutdown mode."));
        SCReturn(TM_ECODE_FAILED);
    } else {
        /* FIXME : need to check option value */
        UtilSignalHandlerSetup(SIGUSR2, SignalHandlerSigusr2Idle);
        DetectEngineSpawnLiveRuleSwapMgmtThread();
        json_object_set_new(server_msg, "message", json_string("Reloading rules"));
    }
    SCReturn(TM_ECODE_OK);
}
#endif

static UnixCommand command;

/**
 * \brief Add a command to the list of commands
 *
 * This function adds a command to the list of commands available
 * through the unix socket.
 * 
 * When a command is received from user through the unix socket, the content
 * of 'Command' field in the JSON message is match against keyword, then the
 * Func is called. See UnixSocketAddPcapFile() for an example.
 *
 * \param keyword name of the command
 * \param Func function to run when command is received
 * \param data a pointer to data that are passed to Func when it is run
 * \param flags a flag now used to tune the command type
 * \retval TM_ECODE_OK in case of success, TM_ECODE_FAILED in case of failure
 */
TmEcode UnixManagerRegisterCommand(const char * keyword,
                                   TmEcode (*Func)(json_t *, json_t *, void *),
                                   void *data, int flags)
{
    SCEnter();
    Command *cmd = NULL;
    Command *lcmd = NULL;

    if (Func == NULL) {
        SCLogError("Null function");
        SCReturnInt(TM_ECODE_FAILED);
    }

    if (keyword == NULL) {
        SCLogError("Null keyword");
        SCReturnInt(TM_ECODE_FAILED);
    }

    TAILQ_FOREACH(lcmd, &command.commands, next) {
        if (!strcmp(keyword, lcmd->name)) {
            SCLogError("%s already registered", keyword);
            SCReturnInt(TM_ECODE_FAILED);
        }
    }

    cmd = SCMalloc(sizeof(Command));
    if (unlikely(cmd == NULL)) {
        SCLogError("Can't alloc cmd");
        SCReturnInt(TM_ECODE_FAILED);
    }
    cmd->name = SCStrdup(keyword);
    if (unlikely(cmd->name == NULL)) {
        SCLogError("Can't alloc cmd name");
        SCFree(cmd);
        SCReturnInt(TM_ECODE_FAILED);
    }
    cmd->Func = Func;
    cmd->data = data;
    cmd->flags = flags;
    /* Add it to the list */
    TAILQ_INSERT_TAIL(&command.commands, cmd, next);

    SCReturnInt(TM_ECODE_OK);
}

/**
 * \brief Add a task to the list of tasks
 *
 * This function adds a task to run in the background. The task is run
 * each time the UnixMain() function exits from select.
 * 
 * \param Func function to run when a command is received
 * \param data a pointer to data that are passed to Func when it is run
 * \retval TM_ECODE_OK in case of success, TM_ECODE_FAILED in case of failure
 */
TmEcode UnixManagerRegisterBackgroundTask(TmEcode (*Func)(void *),
                                          void *data)
{
    SCEnter();
    Task *task = NULL;

    if (Func == NULL) {
        SCLogError("Null function");
        SCReturnInt(TM_ECODE_FAILED);
    }

    task = SCMalloc(sizeof(Task));
    if (unlikely(task == NULL)) {
        SCLogError("Can't alloc task");
        SCReturnInt(TM_ECODE_FAILED);
    }
    task->Func = Func;
    task->data = data;
    /* Add it to the list */
    TAILQ_INSERT_TAIL(&command.tasks, task, next);

    SCReturnInt(TM_ECODE_OK);
}

int UnixManagerInit(void)
{
    command.start_timestamp = time(NULL);
    TAILQ_INIT(&command.commands);
    TAILQ_INIT(&command.tasks);
#ifdef OS_WIN32
    const int ready = PipeNew(&command);
#else
    const int ready = UnixNew(&command);
#endif
    if (!ready) {
        int failure_fatal = 0;
        if (SCConfGetBool("engine.init-failure-fatal", &failure_fatal) != 1) {
            SCLogDebug("ConfGetBool could not load the value.");
        }
        if (failure_fatal) {
            FatalError("Unable to create command endpoint");
        } else {
            SCLogWarning("Unable to create command endpoint");
            return -1;
        }
    }

    /* Init Unix socket */
    UnixManagerRegisterCommand("shutdown", UnixManagerShutdownCommand, NULL, 0);
    UnixManagerRegisterCommand("command-list", UnixManagerListCommand, &command, 0);
    UnixManagerRegisterCommand("help", UnixManagerListCommand, &command, 0);
    UnixManagerRegisterCommand("version", UnixManagerVersionCommand, &command, 0);
    UnixManagerRegisterCommand("uptime", UnixManagerUptimeCommand, &command, 0);
    UnixManagerRegisterCommand("running-mode", UnixManagerRunningModeCommand, &command, 0);
    UnixManagerRegisterCommand("capture-mode", UnixManagerCaptureModeCommand, &command, 0);
    UnixManagerRegisterCommand("conf-get", UnixManagerConfGetCommand, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand("dump-counters", StatsOutputCounterSocket, NULL, 0);
    UnixManagerRegisterCommand("reload-rules", UnixManagerReloadRules, NULL, 0);
    UnixManagerRegisterCommand("ruleset-reload-rules", UnixManagerReloadRules, NULL, 0);
    UnixManagerRegisterCommand("ruleset-reload-nonblocking", UnixManagerNonBlockingReloadRules, NULL, 0);
    UnixManagerRegisterCommand("ruleset-reload-time", UnixManagerReloadTimeCommand, NULL, 0);
    UnixManagerRegisterCommand("ruleset-stats", UnixManagerRulesetStatsCommand, NULL, 0);
    UnixManagerRegisterCommand("ruleset-failed-rules", UnixManagerShowFailedRules, NULL, 0);
#ifdef PROFILE_RULES
    UnixManagerRegisterCommand("ruleset-profile", UnixManagerRulesetProfileCommand, NULL, 0);
    UnixManagerRegisterCommand(
            "ruleset-profile-start", UnixManagerRulesetProfileStartCommand, NULL, 0);
    UnixManagerRegisterCommand(
            "ruleset-profile-stop", UnixManagerRulesetProfileStopCommand, NULL, 0);
#endif
    UnixManagerRegisterCommand("register-tenant-handler", UnixSocketRegisterTenantHandler, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand("unregister-tenant-handler", UnixSocketUnregisterTenantHandler, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand("register-tenant", UnixSocketRegisterTenant, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand("reload-tenant", UnixSocketReloadTenant, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand("reload-tenants", UnixSocketReloadTenants, &command, 0);
    UnixManagerRegisterCommand("unregister-tenant", UnixSocketUnregisterTenant, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand("add-hostbit", UnixSocketHostbitAdd, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand("remove-hostbit", UnixSocketHostbitRemove, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand("list-hostbit", UnixSocketHostbitList, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand("reopen-log-files", UnixManagerReopenLogFiles, NULL, 0);
    UnixManagerRegisterCommand("memcap-set", UnixSocketSetMemcap, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand("memcap-show", UnixSocketShowMemcap, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand("memcap-list", UnixSocketShowAllMemcap, NULL, 0);

    UnixManagerRegisterCommand("dataset-add", UnixSocketDatasetAdd, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand("dataset-remove", UnixSocketDatasetRemove, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand(
            "dataset-add-json", UnixSocketDatajsonAdd, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand(
            "get-flow-stats-by-id", UnixSocketGetFlowStatsById, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand("dataset-dump", UnixSocketDatasetDump, NULL, 0);
    UnixManagerRegisterCommand(
            "dataset-clear", UnixSocketDatasetClear, &command, UNIX_CMD_TAKE_ARGS);
    UnixManagerRegisterCommand(
            "dataset-lookup", UnixSocketDatasetLookup, &command, UNIX_CMD_TAKE_ARGS);

    return 0;
}

typedef struct UnixManagerThreadData_ {
    int padding;
} UnixManagerThreadData;

static TmEcode UnixManagerThreadInit(ThreadVars *t, const void *initdata, void **data)
{
    UnixManagerThreadData *utd = SCCalloc(1, sizeof(*utd));
    if (utd == NULL)
        return TM_ECODE_FAILED;

    *data = utd;
    return TM_ECODE_OK;
}

static TmEcode UnixManagerThreadDeinit(ThreadVars *t, void *data)
{
    SCFree(data);
    return TM_ECODE_OK;
}

static TmEcode UnixManager(ThreadVars *th_v, void *thread_data)
{
    /* set the thread name */
    SCLogDebug("%s started...", th_v->name);

    /* Set the threads capability */
    th_v->cap_flags = 0;
    SCDropCaps(th_v);

    TmThreadsSetFlag(th_v, THV_INIT_DONE | THV_RUNNING);

    while (1) {
#ifdef OS_WIN32
        int ret = PipeMain(&command);
#else
        int ret = UnixMain(&command);
#endif
        if (ret == 0) {
            SCLogError("Fatal error on command endpoint");
        }

        if ((ret == 0) || (TmThreadsCheckFlag(th_v, THV_KILL))) {
#ifdef OS_WIN32
            PipeCloseAll(&command);
#else
            UnixClient *item;
            UnixClient *titem;
            TAILQ_FOREACH_SAFE(item, &(&command)->clients, next, titem) {
                close(item->fd);
                UnixClientFree(item);
            }

            /* Close the socket and remove the socket file.
             * The cleanup is done in the shutdown path of UnixManager(),
             * which is reached uniformly whether shutdown is triggered by
             * a fatal error or a signal (e.g. SIGTERM) via THV_KILL. This
             * also applies for a clean shutdown via 'suricatasc -c shutdown'.
             * Guarded by command.socket so this only runs once. */
            if (command.socket != -1) {
                close(command.socket);
                command.socket = -1;
                if (unlink(command.sockettarget) != 0 && errno != ENOENT) {
                    SCLogWarning("unable to remove unix socket file %s: %s", command.sockettarget,
                            strerror(errno));
                } else {
                    SCLogDebug("unix socket file '%s' removed", command.sockettarget);
                }
                SCLogInfo("unix socket '%s' closed", command.sockettarget);
            }
#endif

            StatsSyncCounters(&th_v->stats);
            break;
        }

        UnixCommandBackgroundTasks(&command);
    }
    return TM_ECODE_OK;
}

/** \brief Spawn the unix socket manager thread
 *
 * \param mode if set to 1, init failure cause suricata exit
 * */
void UnixManagerThreadSpawn(int mode)
{
    ThreadVars *tv_unixmgr = NULL;

    SCCtrlCondInit(&unix_manager_ctrl_cond, NULL);
    SCCtrlMutexInit(&unix_manager_ctrl_mutex, NULL);

    tv_unixmgr = TmThreadCreateCmdThreadByName(thread_name_unix_socket,
                                          "UnixManager", 0);

    if (tv_unixmgr == NULL) {
        FatalError("TmThreadsCreate failed");
    }
    if (TmThreadSpawn(tv_unixmgr) != TM_ECODE_OK) {
        FatalError("TmThreadSpawn failed");
    }
    if (mode == 1) {
        if (TmThreadsCheckFlag(tv_unixmgr, THV_RUNNING_DONE)) {
            FatalError("Unix socket init failed");
        }
    }
}

// TODO can't think of a good name
void UnixManagerThreadSpawnNonRunmode(const bool unix_socket)
{
    /* Spawn the unix socket manager thread */
    if (unix_socket) {
        if (UnixManagerInit() == 0) {
            UnixManagerRegisterCommand("iface-stat", LiveDeviceIfaceStat, NULL,
                    UNIX_CMD_TAKE_ARGS);
            UnixManagerRegisterCommand("iface-list", LiveDeviceIfaceList, NULL, 0);
#ifndef OS_WIN32
            UnixManagerRegisterCommand("iface-bypassed-stat",
                                       LiveDeviceGetBypassedStats, NULL, 0);
            /* For backward compatibility */
            UnixManagerRegisterCommand("ebpf-bypassed-stat",
                                       LiveDeviceGetBypassedStats, NULL, 0);
#endif
#ifdef OS_WIN32
            if (!PipeValidateCommands(&command)) {
                PipeCloseAll(&command);
                int failure_fatal = 0;
                if (SCConfGetBool("engine.init-failure-fatal", &failure_fatal) && failure_fatal)
                    FatalError("Invalid command pipe allowlist");
                return;
            }
#endif
            UnixManagerThreadSpawn(0);
        }
    }
}

/**
 * \brief Used to kill unix manager thread(s).
 *
 * \todo Kinda hackish since it uses the tv name to identify unix manager
 *       thread.  We need an all weather identification scheme.
 */
void UnixSocketKillSocketThread(void)
{
    ThreadVars *tv = NULL;

again:
    SCMutexLock(&tv_root_lock);

    /* unix manager thread(s) is/are a part of command threads */
    tv = tv_root[TVT_CMD];

    while (tv != NULL) {
        if (strcasecmp(tv->name, "UnixManagerThread") == 0) {
            /* If the thread dies during init it will have
             * THV_RUNNING_DONE set, so we can set the correct flag
             * and exit.
             */
            if (TmThreadsCheckFlag(tv, THV_RUNNING_DONE)) {
                TmThreadsSetFlag(tv, THV_KILL);
                TmThreadsSetFlag(tv, THV_DEINIT);
                TmThreadsSetFlag(tv, THV_CLOSED);
                break;
            }
            TmThreadsSetFlag(tv, THV_KILL);
            TmThreadsSetFlag(tv, THV_DEINIT);
            /* Be sure it has shut down */
            if (!TmThreadsCheckFlag(tv, THV_CLOSED)) {
                SCMutexUnlock(&tv_root_lock);
                usleep(100);
                goto again;
            }
        }
        tv = tv->next;
    }

    SCMutexUnlock(&tv_root_lock);
}

#else /* HAVE_COMMAND_TRANSPORT */

void UnixManagerThreadSpawn(int mode)
{
    SCLogError("Unix socket is not compiled");
}

void UnixSocketKillSocketThread(void)
{
}

void UnixManagerThreadSpawnNonRunmode(const bool unix_socket_enabled)
{
}

#endif /* HAVE_COMMAND_TRANSPORT */

void TmModuleUnixManagerRegister (void)
{
#ifdef HAVE_COMMAND_TRANSPORT
    tmm_modules[TMM_UNIXMANAGER].name = "UnixManager";
    tmm_modules[TMM_UNIXMANAGER].ThreadInit = UnixManagerThreadInit;
    tmm_modules[TMM_UNIXMANAGER].ThreadDeinit = UnixManagerThreadDeinit;
    tmm_modules[TMM_UNIXMANAGER].Management = UnixManager;
    tmm_modules[TMM_UNIXMANAGER].cap_flags = 0;
    tmm_modules[TMM_UNIXMANAGER].flags = TM_FLAG_COMMAND_TM;
#endif /* HAVE_COMMAND_TRANSPORT */
}
