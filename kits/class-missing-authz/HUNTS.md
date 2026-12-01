# Hunt queries (concept)
- Logins/API calls to management endpoints whose principal lacks the referent-level
  permission (e.g. connector write allowed, parameter-provider read denied).
- File-write attempts to reserved paths via config PID (Karaf: etc/users.properties).
- Asset-events queries for Dags outside caller's read scope.
