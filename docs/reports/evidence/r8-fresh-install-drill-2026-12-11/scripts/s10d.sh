echo "## extra: reinstall on the host whose teardown needs an inventory request $(date -u +%FT%TZ)"
/opt/shapebox/bin/shapebox node service-plan --config /etc/shapebox-input/services.json --output /root/service-plan-reinstall.json > /root/drill/reinstall-plan.out 2>&1; echo plan rc=$?
tail -c 300 /root/drill/reinstall-plan.out; echo
python3 -c 'import json; print("plan_sha256", json.load(open("/root/service-plan-reinstall.json"))["plan_sha256"])' 2>&1
/opt/shapebox/bin/shapebox node service-apply --plan /root/service-plan-reinstall.json; echo apply rc=$?
echo "## original plan replay"
/opt/shapebox/bin/shapebox node service-apply --plan /root/service-plan.json 2>&1 | tail -c 600; echo " replay rc=${PIPESTATUS[0]}"
systemctl show -p Id -p ActiveState shapebox-helper.service shapebox-node.service
