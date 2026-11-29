# Hunt Queries for Radware Cloud WAF Management API Exposure

## Query 1: Unusual API Access Patterns
```
index=weblogs sourcetype=api_access method=GET url="/internal/*" status_code=200
| stats count by src_ip, url, user_agent
| where count > 10
```

## Query 2: External Access to Internal Services
```
index=network_logs dest_port=80 src_ip!=internal_network
| stats count by src_ip, dest_ip, dest_port
| where count > 5
```

## Query 3: Suspicious User Agents
```
index=weblogs sourcetype=api_access user_agent="*" 
| regex user_agent=".*bot.*|.*scanner.*|.*crawler.*"
| stats count by src_ip, user_agent
```

## Query 4: Access from Unusual Geolocations
```
index=weblogs sourcetype=api_access 
| geostats count by src_ip, country
| where count > 100
```

## Query 5: High Volume API Requests
```
index=weblogs sourcetype=api_access 
| timechart span=1h count by src_ip
| where count > 1000
```