# Un solo processo (i limiti per IP stanno in memoria), più thread per le domande in attesa dell'AI.
bind = "0.0.0.0:80"           # porta 80 da utente non root: sysctl ip_unprivileged_port_start nel compose
workers = 1
worker_class = "gthread"
threads = 16                  # anche i download dei PDF (fino a ~35 MB) occupano un thread
timeout = 150                 # una risposta dell'AI può richiedere fino a ~1-2 minuti
graceful_timeout = 30
keepalive = 5
worker_tmp_dir = "/tmp"       # filesystem in sola lettura: unico posto scrivibile
limit_request_line = 2048
limit_request_fields = 40
limit_request_field_size = 4096
accesslog = None              # niente log di accesso (niente IP): bastano gli eventi dell'app
errorlog = "-"
loglevel = "info"
proc_name = "condominio-manuali"
control_socket_disable = True  # niente socket di controllo (superficie in meno; FS in sola lettura)
