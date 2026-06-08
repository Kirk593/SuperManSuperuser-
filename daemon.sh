#!/system/bin/sh
#
# SuperManSuperuser Daemon
# Monitors for root permission requests and logs them
#

LOG_DIR="/data/local/tmp/superuser"
LOG_FILE="$LOG_DIR/root_requests.log"
PID_FILE="$LOG_DIR/daemon.pid"
PACKAGE_LIST_FILE="$LOG_DIR/packages.txt"

# Create log directory if it doesn't exist
mkdir -p "$LOG_DIR"
chmod 777 "$LOG_DIR"

# Write PID
echo $$ > "$PID_FILE"

# Function to log root request
log_root_request() {
    local app_name=$1
    local package_name=$2
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    
    echo "[$timestamp] Root request from: $app_name ($package_name)" >> "$LOG_FILE"
    chmod 666 "$LOG_FILE"
}

# Function to monitor su command attempts
monitor_su_attempts() {
    # Watch for su command execution in processes
    while true; do
        # Check for su process
        ps | grep -v grep | grep "su" > /dev/null 2>&1
        if [ $? -eq 0 ]; then
            local su_process=$(ps | grep -v grep | grep "su")
            local pid=$(echo $su_process | awk '{print $2}')
            local app=$(cat /proc/$pid/cmdline 2>/dev/null | tr '\0' ' ')
            
            if [ -n "$app" ]; then
                log_root_request "$app" "su_attempt"
            fi
        fi
        
        sleep 1
    done
}

# Function to monitor logcat for root requests
monitor_logcat() {
    logcat | while read line; do
        echo "$line" | grep -i "root\|su\|superuser" > /dev/null 2>&1
        if [ $? -eq 0 ]; then
            echo "[$(date '+%Y-%m-%d %H:%M:%S')] $line" >> "$LOG_FILE"
            chmod 666 "$LOG_FILE"
        fi
    done
}

# Main daemon loop
echo "SuperManSuperuser Daemon started (PID: $$)"
echo "[$(date '+%Y-%m-%d %H:%M:%S')] Daemon started" >> "$LOG_FILE"

# Monitor for root requests
while true; do
    # Check for packages trying to access su
    for pkg in $(pm list packages 2>/dev/null | cut -d: -f2); do
        # Check if package has su binary in its scope
        su - -c "ls /data/data/$pkg/" 2>/dev/null | grep -q "su"
        if [ $? -eq 0 ]; then
            log_root_request "$pkg" "$pkg"
        fi
    done
    
    sleep 5
done
