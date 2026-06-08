#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <syslog.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <time.h>
#include <dirent.h>
#include <linux/audit.h>
#include <sys/syscall.h>

#define LOG_DIR "/data/local/tmp/superuser"
#define LOG_FILE LOG_DIR "/root_requests.log"
#define PID_FILE LOG_DIR "/daemon.pid"
#define MAX_PATH 256
#define MAX_APPS 1024

volatile sig_atomic_t running = 1;

void signal_handler(int sig) {
    if (sig == SIGTERM || sig == SIGINT) {
        running = 0;
    }
}

void init_daemon() {
    pid_t pid, sid;
    
    // Fork off the parent process
    pid = fork();
    if (pid < 0) {
        exit(EXIT_FAILURE);
    }
    if (pid > 0) {
        exit(EXIT_SUCCESS);
    }
    
    // Create new SID for child process
    sid = setsid();
    if (sid < 0) {
        exit(EXIT_FAILURE);
    }
    
    // Change to safe directory
    chdir(LOG_DIR);
    
    // Redirect standard files to /dev/null
    freopen("/dev/null", "r", stdin);
    freopen("/dev/null", "w", stdout);
    freopen("/dev/null", "w", stderr);
}

void ensure_log_dir() {
    struct stat st = {0};
    
    if (stat(LOG_DIR, &st) == -1) {
        mkdir(LOG_DIR, 0777);
    }
    chmod(LOG_DIR, 0777);
}

void log_request(const char *app_name, const char *package_name, const char *reason) {
    FILE *fp;
    time_t now;
    struct tm *timeinfo;
    char timestamp[64];
    
    fp = fopen(LOG_FILE, "a");
    if (fp == NULL) {
        return;
    }
    
    time(&now);
    timeinfo = localtime(&now);
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", timeinfo);
    
    fprintf(fp, "[%s] App: %s (Package: %s) - Reason: %s\n", 
            timestamp, app_name, package_name, reason);
    
    fclose(fp);
    chmod(LOG_FILE, 0666);
}

char* get_package_name_from_uid(int uid, char *package_name, size_t size) {
    DIR *dir;
    struct dirent *entry;
    char path[MAX_PATH];
    
    snprintf(path, sizeof(path), "/data/data");
    
    dir = opendir(path);
    if (dir == NULL) {
        snprintf(package_name, size, "unknown_uid_%d", uid);
        return package_name;
    }
    
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_type == DT_DIR && entry->d_name[0] != '.') {
            char stat_path[MAX_PATH];
            struct stat st;
            
            snprintf(stat_path, sizeof(stat_path), "%s/%s", path, entry->d_name);
            if (stat(stat_path, &st) == 0 && st.st_uid == uid) {
                snprintf(package_name, size, "%s", entry->d_name);
                closedir(dir);
                return package_name;
            }
        }
    }
    
    closedir(dir);
    snprintf(package_name, size, "unknown_uid_%d", uid);
    return package_name;
}

void monitor_su_binary() {
    FILE *fp;
    char line[512];
    char package_name[MAX_PATH];
    
    // Check if su binary exists and who's trying to access it
    fp = popen("ls -la /system/bin/su 2>/dev/null || ls -la /system/xbin/su 2>/dev/null", "r");
    if (fp == NULL) {
        return;
    }
    
    while (fgets(line, sizeof(line), fp) != NULL) {
        // Log any access attempts
        if (strlen(line) > 0) {
            get_package_name_from_uid(getuid(), package_name, sizeof(package_name));
            log_request(package_name, package_name, "su binary access detected");
        }
    }
    pclose(fp);
}

void monitor_root_processes() {
    FILE *fp;
    char line[512];
    char package_name[MAX_PATH];
    int uid;
    
    // Monitor running processes for root-level activity
    fp = popen("ps -A 2>/dev/null | grep -E 'root|system'", "r");
    if (fp == NULL) {
        return;
    }
    
    while (fgets(line, sizeof(line), fp) != NULL) {
        // Parse process info and check for suspicious activity
        if (strstr(line, "su") || strstr(line, "sudo")) {
            log_request("system_process", "root_process", "Root process detected");
        }
    }
    pclose(fp);
}

void monitor_audit_logs() {
    FILE *fp;
    char line[1024];
    
    // Monitor audit logs for capability requests
    fp = popen("cat /proc/net/unix 2>/dev/null | grep -i socket", "r");
    if (fp == NULL) {
        return;
    }
    
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strstr(line, "su") || strstr(line, "root")) {
            log_request("audit_system", "capability", "Privilege escalation attempt detected");
        }
    }
    pclose(fp);
}

void monitor_magisk_socket() {
    // Check for Magisk socket communication
    struct stat st;
    
    if (stat("/dev/socket/magisk", &st) == 0) {
        log_request("magisk", "root_manager", "Magisk root request socket detected");
    }
}

void save_pid() {
    FILE *fp;
    
    fp = fopen(PID_FILE, "w");
    if (fp != NULL) {
        fprintf(fp, "%d\n", getpid());
        fclose(fp);
        chmod(PID_FILE, 0666);
    }
}

int main() {
    ensure_log_dir();
    init_daemon();
    
    // Set up signal handlers
    signal(SIGTERM, signal_handler);
    signal(SIGINT, signal_handler);
    
    // Save daemon PID
    save_pid();
    
    // Open syslog
    openlog("SuperManSuperuser", LOG_PID | LOG_CONS, LOG_DAEMON);
    syslog(LOG_INFO, "SuperManSuperuser daemon started (PID: %d)", getpid());
    
    // Main daemon loop
    while (running) {
        // Monitor various sources for root requests
        monitor_su_binary();
        monitor_root_processes();
        monitor_audit_logs();
        monitor_magisk_socket();
        
        // Sleep for 2 seconds before next check
        sleep(2);
    }
    
    syslog(LOG_INFO, "SuperManSuperuser daemon stopped");
    closelog();
    
    // Clean up PID file
    unlink(PID_FILE);
    
    return EXIT_SUCCESS;
}
