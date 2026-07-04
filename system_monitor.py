import psutil

def get_system_status():
    return {
        "cpu": round(psutil.cpu_percent(interval=0.5), 1),
        "ram": round(psutil.virtual_memory().percent, 1),
        "disk": round(psutil.disk_usage('/').percent, 1)
    }