# Five-minute demo

This walkthrough starts the local stack, creates an analyst account, loads
synthetic dashboard and alert data, and sends one live sensor-simulator
scenario. It demonstrates how GridWatch detects and reports a cable
disturbance; it does not demonstrate theft prevention. Windows and firewall
records in the project are synthetic. The ESP32 prototype has not been tested
on hardware.

Current leakage sensing and LoRa communication are planned, not built.

Run these commands from the repository root in PowerShell. The user and device
creation commands prompt for credentials. Keep the device token file local.

## 1. Start GridWatch

```powershell
docker compose up --build -d
```

Wait for the services to start, then open
[http://localhost:8000/health/](http://localhost:8000/health/). The response
should report service health.

## 2. Create the demo analyst

```powershell
docker compose exec web python manage.py create_user demo-analyst --role analyst
```

Open [http://localhost:8000/accounts/login/](http://localhost:8000/accounts/login/)
and sign in as `demo-analyst`.

## 3. Seed synthetic log and sensor activity

```powershell
docker compose exec web python manage.py seed_demo --with-sensors
```

Open [http://localhost:8000/alerts/](http://localhost:8000/alerts/) to review
the seeded alerts, including physical and cross-domain examples.

## 4. Seed phase 6 health and baseline activity

```powershell
docker compose exec web python manage.py seed_phase6_demo
```

Open [http://localhost:8000/system/](http://localhost:8000/system/) to review
the system health and pipeline view.

## 5. Create a sensor identity and simulate a cable disturbance

Create a separate demo device and store its token in an ignored local file:

```powershell
docker compose exec web python manage.py create_device --id demo-cable-01 --site "Demo yard" --location "Fence cable" --type tilt_motion --gateway-host edge-gateway --heartbeat 60 --token-file captures/demo-cable-01.json
```

Open [http://localhost:8000/devices/](http://localhost:8000/devices/) to see
the registered device.

Run one live tamper scenario. It sends heartbeats and a synthetic tamper event
through the authenticated sensor ingest API:

```powershell
docker compose exec web python scripts/sensor_simulator.py --base-url http://web:8000 --tokens captures/demo-cable-01.json --devices demo-cable-01 --scenario tamper --interval 10 --duration 60
```

Open [http://localhost:8000/devices/demo-cable-01/](http://localhost:8000/devices/demo-cable-01/)
to check the device, then open
[http://localhost:8000/alerts/](http://localhost:8000/alerts/) to review the
physical alert.

The simulator scenario is not a hardware test. Physical results remain
untested on hardware until a real result is reported.
