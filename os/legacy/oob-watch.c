/*
 * Read-only watcher for boards whose glibc is too old for the Rust daemon.
 *
 * It lists snap squashfs mounts and processes whose executable lives under
 * /snap. It does not call the snap client, load BPF, or signal a process.
 * SPEC-010.
 */

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

static int starts_with(const char *text, const char *prefix) {
    size_t n = strlen(prefix);
    return strncmp(text, prefix, n) == 0;
}

static void unescape_mount(const char *in, char *out, size_t out_len) {
    size_t j = 0;
    size_t i = 0;
    while (in[i] != '\0' && j + 1 < out_len) {
        if (in[i] == '\\' && in[i + 1] >= '0' && in[i + 1] <= '7') {
            int value = 0;
            int k;
            for (k = 1; k <= 3 && in[i + k] >= '0' && in[i + k] <= '7'; k++) {
                value = value * 8 + (in[i + k] - '0');
            }
            out[j++] = (char)value;
            i += (size_t)k;
        } else {
            out[j++] = in[i++];
        }
    }
    out[j] = '\0';
}

static int socket_present(void) {
    struct stat st;
    if (stat("/run/snapd.socket", &st) == 0) {
        return 1;
    }
    if (stat("/run/snapd/socket", &st) == 0) {
        return 1;
    }
    return 0;
}

static unsigned list_mounts(void) {
    FILE *file = fopen("/proc/mounts", "r");
    char line[1024];
    unsigned count = 0;
    if (file == NULL) {
        printf("snap-mount-error errno=%d\n", errno);
        return 0;
    }
    while (fgets(line, sizeof line, file) != NULL) {
        char device[256];
        char raw_point[512];
        char fstype[64];
        char point[512];
        char *slash;
        char *rev;
        if (sscanf(line, "%255s %511s %63s", device, raw_point, fstype) != 3) {
            continue;
        }
        if (strcmp(fstype, "squashfs") != 0) {
            continue;
        }
        unescape_mount(raw_point, point, sizeof point);
        if (!starts_with(point, "/snap/")) {
            continue;
        }
        slash = strchr(point + 6, '/');
        if (slash == NULL) {
            continue;
        }
        *slash = '\0';
        rev = slash + 1;
        printf("snap-mount name=%s rev=%s path=/snap/%s/%s\n", point + 6, rev, point + 6, rev);
        count++;
    }
    fclose(file);
    return count;
}

static int comm_of(const char *pid, char *out, size_t out_len) {
    char path[320];
    FILE *file;
    snprintf(path, sizeof path, "/proc/%s/comm", pid);
    file = fopen(path, "r");
    if (file == NULL) {
        return 0;
    }
    if (fgets(out, (int)out_len, file) == NULL) {
        fclose(file);
        return 0;
    }
    fclose(file);
    out[strcspn(out, "\n")] = '\0';
    return 1;
}

static unsigned list_procs(void) {
    DIR *dir = opendir("/proc");
    struct dirent *entry;
    unsigned count = 0;
    if (dir == NULL) {
        printf("snap-proc-error errno=%d\n", errno);
        return 0;
    }
    while ((entry = readdir(dir)) != NULL) {
        char link_path[320];
        char exe[512];
        char comm[64];
        ssize_t n;
        const char *name = entry->d_name;
        if (!isdigit((unsigned char)name[0])) {
            continue;
        }
        snprintf(link_path, sizeof link_path, "/proc/%s/exe", name);
        n = readlink(link_path, exe, sizeof exe - 1);
        if (n < 0) {
            continue;
        }
        exe[n] = '\0';
        if (!starts_with(exe, "/snap/")) {
            continue;
        }
        if (!comm_of(name, comm, sizeof comm)) {
            snprintf(comm, sizeof comm, "?");
        }
        printf("snap-proc pid=%s comm=%s exe=%s\n", name, comm, exe);
        count++;
    }
    closedir(dir);
    return count;
}

int main(void) {
    struct utsname uts;
    unsigned mounts;
    unsigned procs;
    if (uname(&uts) == 0) {
        printf("runtime sysname=%s release=%s machine=%s\n", uts.sysname, uts.release, uts.machine);
    }
    mounts = list_mounts();
    procs = list_procs();
    printf(
        "snap-summary mounts=%u socket=%s procs=%u\n",
        mounts,
        socket_present() ? "present" : "absent",
        procs);
    return 0;
}
