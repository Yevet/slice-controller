#!/bin/bash
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Safety check to prevent running against prod clusters
CURRENT_CONTEXT=$(kubectl config current-context 2>/dev/null || echo "unknown")
if [[ "$CURRENT_CONTEXT" != *"kind-"* ]] && [[ "$CURRENT_CONTEXT" != "kind" ]]; then
    echo "ERROR: Current kubectl context is '$CURRENT_CONTEXT'. This script must only be run against a kind cluster."
    exit 1
fi

set -eo pipefail

# --- Configuration ---
MOCK_GCE_URL="${MOCK_GCE_URL:-http://localhost:8080}"
API_ENDPOINT="$MOCK_GCE_URL/inject/mig"
TOPO_INFO_ENDPOINT="$MOCK_GCE_URL/inject/topology-info"
INTERCONNECT_HEALTH_ENDPOINT="$MOCK_GCE_URL/inject/interconnect-health"
OP_STATUS_ENDPOINT="$MOCK_GCE_URL/inject/op-status"
NAMESPACE="slice-controller-system"
DEPLOYMENT="slice-controller-controller-manager"

PF_PID=""
ORIG_ARGS=""
ARGS_PATCHED=false
TMP_DIR=$(mktemp -d)
NP1_ORIG_4X4X4=""
NP2_ORIG_4X4X4=""
NP1_ORIG_2X2X1=""
RES_LABELS_ADDED=false
SLICE_1=""
SLICE_2=""

cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
    # Clear mock GCE and delete any remaining test slices while controller still has AIR flags
    # so no slice is left stranded with an AIR finalizer on early exit.
    curl -sf -X POST "$MOCK_GCE_URL/clear" > /dev/null 2>&1 || true
    for s in "$SLICE_1" "$SLICE_2"; do
        if [ -n "$s" ] && kubectl get slice "$s" -n default > /dev/null 2>&1; then
            kubectl delete slice "$s" -n default --ignore-not-found --wait=false > /dev/null 2>&1 || true
            wait_for_slice_deleted "$s" 20 > /dev/null 2>&1 || \
                kubectl patch slice "$s" -n default --type=merge -p '{"metadata":{"finalizers":null}}' > /dev/null 2>&1 || true
        fi
    done
    if [ "$RES_LABELS_ADDED" = "true" ]; then
        for node in $NP1_NODES $NP2_NODES; do
            kubectl label node "$node" \
                "cloud.google.com/reservation-block-name-" \
                "cloud.google.com/reservation-subblock-name-" > /dev/null 2>&1 || true
        done
    fi
    if [ -n "$NP1_ORIG_4X4X4" ]; then
        for node in $NP1_NODES; do
            kubectl label node "$node" "cloud.google.com/gke-tpu-partition-4x4x4-id=$NP1_ORIG_4X4X4" --overwrite > /dev/null 2>&1 || true
        done
    fi
    if [ -n "$NP2_ORIG_4X4X4" ]; then
        for node in $NP2_NODES; do
            kubectl label node "$node" "cloud.google.com/gke-tpu-partition-4x4x4-id=$NP2_ORIG_4X4X4" --overwrite > /dev/null 2>&1 || true
        done
    fi
    if [ -n "$NP1_ORIG_2X2X1" ] && [ -n "$FIRST_NP1" ]; then
        kubectl label node "$FIRST_NP1" "cloud.google.com/gke-tpu-partition-2x2x1-id=$NP1_ORIG_2X2X1" --overwrite > /dev/null 2>&1 || true
    fi
    if [ "$ARGS_PATCHED" = "true" ] && [ -n "$ORIG_ARGS" ]; then
        echo "Restoring original args on $DEPLOYMENT..."
        kubectl patch deployment "$DEPLOYMENT" -n "$NAMESPACE" --type=json \
            -p="[{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/args\",\"value\":${ORIG_ARGS}}]" > /dev/null 2>&1 || true
        kubectl rollout status deployment/"$DEPLOYMENT" -n "$NAMESPACE" --timeout=120s > /dev/null 2>&1 || true
    fi
    if [ -n "$PF_PID" ]; then
        kill "$PF_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT

# --- Helper Functions ---

ensure_air_controller_flags() {
    echo "Checking if Slice Controller has AIR flags enabled..."
    ORIG_ARGS=$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" -o jsonpath='{.spec.template.spec.containers[0].args}')
    local current_args
    current_args=$(kubectl get deployment "$DEPLOYMENT" -n "$NAMESPACE" -o jsonpath='{.spec.template.spec.containers[0].args[*]}' 2>/dev/null || echo "")

    CLUSTER_HASH=""
    for arg in $current_args; do
        if [[ "$arg" == --cluster-hash=* ]]; then
            CLUSTER_HASH="${arg#--cluster-hash=}"
        fi
    done
    if [ -z "$CLUSTER_HASH" ]; then
        CLUSTER_HASH="testclusterhash"
    fi

    local patches=()
    if [[ "$current_args" != *"--use-accelerator-interconnect-resource=true"* ]]; then
        patches+=('{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--use-accelerator-interconnect-resource=true"}')
    fi
    if [[ "$current_args" != *"--supported-air-accelerators="* ]]; then
        patches+=('{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--supported-air-accelerators=tpu7x"}')
    fi

    if [ "${#patches[@]}" -gt 0 ]; then
        local patch_json
        patch_json="[$(IFS=,; echo "${patches[*]}")]"
        echo "  -> Appending AIR flags to $DEPLOYMENT..."
        kubectl patch deployment "$DEPLOYMENT" -n "$NAMESPACE" --type=json -p="$patch_json"
        ARGS_PATCHED=true
        echo "  -> Waiting for $DEPLOYMENT rollout..."
        kubectl rollout status deployment/"$DEPLOYMENT" -n "$NAMESPACE" --timeout=120s
        sleep 5
    else
        echo "  -> AIR flags already enabled on $DEPLOYMENT."
    fi
}

wait_for_slice_status() {
    local slice_name="$1"
    local expected_status="$2"
    local timeout="${3:-60}"
    echo "Waiting for slice '$slice_name' to be in $expected_status state (timeout: ${timeout}s)..."
    local elapsed=0
    while true; do
        STATUS=$(kubectl get slice "$slice_name" -n default -o jsonpath='{.status.conditions[?(@.type=="Ready")].reason}' 2>/dev/null || echo "NotFound")
        if [ "$STATUS" == "$expected_status" ]; then
            echo "  -> Slice '$slice_name' is $expected_status!"
            return 0
        fi
        if [ "$elapsed" -ge "$timeout" ]; then
            echo "  -> ERROR: Timeout waiting for slice '$slice_name' to become $expected_status (current: $STATUS)."
            kubectl describe slice "$slice_name" || true
            return 1
        fi
        echo "   Current status: $STATUS. Waiting 3 seconds... ($elapsed/${timeout}s)"
        sleep 3
        elapsed=$((elapsed + 3))
    done
}

wait_for_slice_deleted() {
    local slice_name="$1"
    local timeout="${2:-60}"
    echo "Waiting for slice '$slice_name' to be fully deleted (timeout: ${timeout}s)..."
    local elapsed=0
    while kubectl get slice "$slice_name" -n default > /dev/null 2>&1; do
        if [ "$elapsed" -ge "$timeout" ]; then
            echo "  -> ERROR: Timeout waiting for slice '$slice_name' to be deleted."
            kubectl describe slice "$slice_name" || true
            return 1
        fi
        echo "   Slice '$slice_name' still exists. Waiting 3 seconds... ($elapsed/${timeout}s)"
        sleep 3
        elapsed=$((elapsed + 3))
    done
    echo "  -> Slice '$slice_name' has been deleted."
    return 0
}

cleanup_slice() {
    local slice_name="$1"
    echo "Cleaning up slice '$slice_name'..."
    kubectl delete slice "$slice_name" -n default --ignore-not-found --wait=false || true
    wait_for_slice_deleted "$slice_name" 30 || true
}

inject_interconnect_health() {
    local slice_name="$1"
    local state="$2"
    local topology="${3:-4x4x8}"
    local err_msg="${4:-}"
    echo "Injecting Interconnect health state '$state' for slice '$slice_name'..."
    local payload
    payload=$(printf '{"sliceName": "%s", "acceleratorTopologyState": "%s", "acceleratorTopology": "%s", "errorMessage": "%s"}' \
        "$slice_name" "$state" "$topology" "$err_msg")
    curl -sf -X POST -H "Content-Type: application/json" -d "$payload" "$INTERCONNECT_HEALTH_ENDPOINT" > /dev/null
}

clear_interconnect_health() {
    local slice_name="$1"
    echo "Clearing injected Interconnect health for slice '$slice_name'..."
    local payload
    payload=$(printf '{"sliceName": "%s"}' "$slice_name")
    curl -sf -X DELETE -H "Content-Type: application/json" -d "$payload" "$INTERCONNECT_HEALTH_ENDPOINT" > /dev/null
}

verify_air_annotations() {
    local slice_name="$1"
    local backend
    local ic_name
    local ic_zone
    local expected_ic
    backend=$(kubectl get slice "$slice_name" -n default -o jsonpath='{.metadata.annotations.accelerator\.gke\.io/provisioning-backend}')
    ic_name=$(kubectl get slice "$slice_name" -n default -o jsonpath='{.metadata.annotations.accelerator\.gke\.io/interconnect-name}')
    ic_zone=$(kubectl get slice "$slice_name" -n default -o jsonpath='{.metadata.annotations.accelerator\.gke\.io/interconnect-zone}')
    expected_ic="${slice_name}-${CLUSTER_HASH:0:8}"

    echo "Verifying AIR annotations on slice '$slice_name':"
    echo "  provisioning-backend: $backend"
    echo "  interconnect-name:    $ic_name"
    echo "  interconnect-zone:    $ic_zone"

    if [ "$backend" != "accelerator-interconnect-resource" ]; then
        echo "  -> ERROR: Expected provisioning-backend='accelerator-interconnect-resource', got '$backend'"
        exit 1
    fi
    if [ "$ic_name" != "$expected_ic" ]; then
        echo "  -> ERROR: Expected interconnect-name='$expected_ic', got '$ic_name'"
        exit 1
    fi
    if [ -z "$ic_zone" ]; then
        echo "  -> ERROR: Expected non-empty interconnect-zone annotation"
        exit 1
    fi
    echo "  -> AIR annotations verified!"
}

verify_node_slice_labels() {
    local slice_name="$1"
    local expected_count="$2"
    local timeout="${3:-45}"
    local elapsed=0
    echo "Waiting for NodeLabeled=True and $expected_count labeled nodes for '$slice_name' (timeout: ${timeout}s)..."
    while true; do
        local node_labeled_status
        local count
        node_labeled_status=$(kubectl get slice "$slice_name" -n default -o jsonpath='{.status.conditions[?(@.type=="NodeLabeled")].status}' 2>/dev/null || true)
        count=$(kubectl get nodes -l "cloud.google.com/gke-tpu-slice=$slice_name" --no-headers 2>/dev/null | wc -l | tr -d ' ')
        if [ "$node_labeled_status" = "True" ] && [ "$count" -eq "$expected_count" ]; then
            echo "  -> Verified NodeLabeled=True and $count nodes labeled with cloud.google.com/gke-tpu-slice=$slice_name!"
            return 0
        fi
        if [ "$elapsed" -ge "$timeout" ]; then
            echo "  -> ERROR: Timeout waiting for NodeLabeled=True (got '$node_labeled_status') and $expected_count labeled nodes (got $count)"
            exit 1
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
}

wait_for_nodes_unlabeled() {
    local slice_name="$1"
    local timeout="${2:-30}"
    local elapsed=0
    echo "Waiting for nodes of slice '$slice_name' to be unlabeled (timeout: ${timeout}s)..."
    while true; do
        local count
        count=$(kubectl get nodes -l "cloud.google.com/gke-tpu-slice=$slice_name" --no-headers 2>/dev/null | wc -l | tr -d ' ')
        if [ "$count" -eq 0 ]; then
            echo "  -> All nodes for slice '$slice_name' are unlabeled!"
            return 0
        fi
        if [ "$elapsed" -ge "$timeout" ]; then
            echo "  -> ERROR: Timeout waiting for nodes of '$slice_name' to be unlabeled ($count nodes still labeled)."
            return 1
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
}

wait_for_query_formability_called() {
    local timeout="${1:-30}"
    local elapsed=0
    echo "Verifying mock GCE QueryFormability endpoint is exercised via GET /qps (timeout: ${timeout}s)..."
    while true; do
        local qps_out
        local count
        qps_out=$(curl -sf "$MOCK_GCE_URL/qps" 2>/dev/null || true)
        count=$(awk '/^- QueryFormability:/{flag=1; next} /^- /{flag=0} flag && /Count \(last 10s\):/{print $NF; exit}' <<< "$qps_out")
        if [[ "$count" =~ ^[0-9]+$ ]] && [ "$count" -gt 0 ]; then
            echo "  -> Verified QueryFormability hit in mock GCE (Count last 10s: $count)!"
            return 0
        fi
        if [ "$elapsed" -ge "$timeout" ]; then
            echo "  -> ERROR: Timeout waiting for QueryFormability to be called in mock GCE."
            echo "$qps_out"
            return 1
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
}

# --- Main Script ---

echo "Checking if Slice CRD is installed..."
if ! kubectl get crd slices.accelerator.gke.io > /dev/null 2>&1; then
    echo "Error: The Slice CRD is not installed."
    exit 1
fi
echo "-> Slice CRD is installed."

echo "Checking connection to mock GCE server at $MOCK_GCE_URL..."
if ! curl -sf -X POST "$MOCK_GCE_URL/clear" > /dev/null; then
    echo "  -> Port-forward not active. Starting kubectl port-forward to mock-gce-service:8080..."
    kubectl port-forward -n "$NAMESPACE" service/mock-gce-service 8080:8080 > /dev/null 2>&1 &
    PF_PID=$!
    sleep 3
    if ! curl -sf -X POST "$MOCK_GCE_URL/clear" > /dev/null; then
        echo "Error: Could not connect to mock GCE server at $MOCK_GCE_URL even after starting port-forward."
        exit 1
    fi
fi
echo "-> Connected to mock GCE server."

ensure_air_controller_flags

echo ""
echo "========================================================="
echo "  AIR BACKEND HAPPY PATH E2E TESTS"
echo "========================================================="
echo ""

# ==============================================================================
# Test Case 1: AIR Super-Slice (4x4x8) Happy Path & Health State Transitions
# ==============================================================================
echo "========================================================="
echo "Test Case 1: AIR Super-Slice (4x4x8) Create, Health Transitions & Delete"
echo "========================================================="
echo ""

SLICE_1="air-superslice-happy"
HASH1=$(head /dev/urandom | tr -dc 'a-f0-9' | fold -w 8 | head -n 1)
HASH2=$(head /dev/urandom | tr -dc 'a-f0-9' | fold -w 8 | head -n 1)

curl -sf -X POST "$MOCK_GCE_URL/clear" > /dev/null
cleanup_slice "$SLICE_1"

echo "Labeling np-t1 ($HASH1) and np-t2 ($HASH2) nodes..."
NP1_NODES=$(kubectl get nodes -l cloud.google.com/gke-nodepool="np-t1" -o jsonpath='{.items[*].metadata.name}')
NP2_NODES=$(kubectl get nodes -l cloud.google.com/gke-nodepool="np-t2" -o jsonpath='{.items[*].metadata.name}')
NP1_COUNT=$(wc -w <<< "$NP1_NODES" | tr -d ' ')
NP2_COUNT=$(wc -w <<< "$NP2_NODES" | tr -d ' ')
TOTAL_SUPER_NODES=$((NP1_COUNT + NP2_COUNT))

FIRST_NP1=$(awk '{print $1}' <<< "$NP1_NODES")
FIRST_NP2=$(awk '{print $1}' <<< "$NP2_NODES")
NP1_ORIG_4X4X4=$(kubectl get node "$FIRST_NP1" -o jsonpath='{.metadata.labels.cloud\.google\.com/gke-tpu-partition-4x4x4-id}' 2>/dev/null || true)
NP2_ORIG_4X4X4=$(kubectl get node "$FIRST_NP2" -o jsonpath='{.metadata.labels.cloud\.google\.com/gke-tpu-partition-4x4x4-id}' 2>/dev/null || true)
NP1_ORIG_2X2X1=$(kubectl get node "$FIRST_NP1" -o jsonpath='{.metadata.labels.cloud\.google\.com/gke-tpu-partition-2x2x1-id}' 2>/dev/null || true)

MIG_1="gke-test-maintenance-np-t1-12345678-grp"
MIG_2="gke-test-maintenance-np-t2-12345678-grp"

RES_LABELS_ADDED=true
for node in $NP1_NODES; do
    kubectl label node "$node" \
        "cloud.google.com/gke-tpu-partition-4x4x4-id=$HASH1" \
        "cloud.google.com/reservation-block-name=mock-block" \
        "cloud.google.com/reservation-subblock-name=$MIG_1" --overwrite > /dev/null
done
for node in $NP2_NODES; do
    kubectl label node "$node" \
        "cloud.google.com/gke-tpu-partition-4x4x4-id=$HASH2" \
        "cloud.google.com/reservation-block-name=mock-block" \
        "cloud.google.com/reservation-subblock-name=$MIG_2" --overwrite > /dev/null
done

echo "Injecting MIG and QueryFormability topology info for $MIG_1 and $MIG_2..."
for item in "$MIG_1:$HASH1" "$MIG_2:$HASH2"; do
    MIG_NAME="${item%%:*}"
    PART_ID="${item##*:}"
    payload=$(printf '{"sliceName": "%s", "migName": "%s", "partitionId": "%s"}' "$SLICE_1" "$MIG_NAME" "$PART_ID")
    curl -sf -X POST -H "Content-Type: application/json" -d "$payload" "$API_ENDPOINT" > /dev/null

    topo_payload=$(printf '{"sliceName": "%s", "igmName": "%s", "topologies": {"%s": {"acceleratorTopology": "4x4x4", "acceleratorTopologyHealth": "HEALTHY", "instancesHealth": "ALL_HEALTHY"}}}' \
        "$SLICE_1" "$MIG_NAME" "$PART_ID")
    curl -sf -X POST -H "Content-Type: application/json" -d "$topo_payload" "$TOPO_INFO_ENDPOINT" > /dev/null
done

YAML_1="${TMP_DIR}/${SLICE_1}.yaml"
cat <<EOF > "$YAML_1"
apiVersion: accelerator.gke.io/v1beta1
kind: Slice
metadata:
  name: $SLICE_1
spec:
  type: "tpu7x"
  topology: "4x4x8"
  partitionIds:
    - "$HASH1"
    - "$HASH2"
EOF

echo "Creating AIR super-slice '$SLICE_1'..."
kubectl apply -f "$YAML_1"

wait_for_slice_status "$SLICE_1" "ACTIVE" 60
verify_air_annotations "$SLICE_1"
verify_node_slice_labels "$SLICE_1" "$TOTAL_SUPER_NODES"
wait_for_query_formability_called 30

echo ""
echo "Testing AIR Interconnect health transition -> ACTIVE_DEGRADED..."
inject_interconnect_health "$SLICE_1" "ACTIVE_DEGRADED" "4x4x8"
wait_for_slice_status "$SLICE_1" "ACTIVE_DEGRADED" 45

echo ""
echo "Testing AIR Interconnect health transition -> FAILED (should preserve node labels until deletion)..."
inject_interconnect_health "$SLICE_1" "FAILED" "4x4x8" "mock optical switch failure"
wait_for_slice_status "$SLICE_1" "FAILED" 45
FAILED_MSG=$(kubectl get slice "$SLICE_1" -n default -o jsonpath='{.status.conditions[?(@.type=="Ready")].message}')
if [[ "$FAILED_MSG" != *"mock optical switch failure"* ]]; then
    echo "  -> ERROR: Expected Ready message to contain 'mock optical switch failure', got '$FAILED_MSG'"
    exit 1
fi
echo "  -> Verified FAILED condition message: $FAILED_MSG"
verify_node_slice_labels "$SLICE_1" "$TOTAL_SUPER_NODES"

echo ""
echo "Testing AIR Interconnect recovery -> ACTIVE (should restore Ready=True)..."
clear_interconnect_health "$SLICE_1"
wait_for_slice_status "$SLICE_1" "ACTIVE" 45

echo ""
echo "Deleting AIR super-slice '$SLICE_1'..."
kubectl delete -f "$YAML_1"
wait_for_slice_deleted "$SLICE_1" 60
wait_for_nodes_unlabeled "$SLICE_1" 30

echo "✅ Test Case 1 PASSED: AIR Super-Slice Happy Path & Health Transitions verified."
echo ""

# ==============================================================================
# Test Case 2: AIR Sub-Slice (2x2x1) Happy Path & 404 Optical Barrier on Delete
# ==============================================================================
echo "========================================================="
echo "Test Case 2: AIR Sub-Slice (2x2x1) Happy Path & 404 Optical Barrier"
echo "========================================================="
echo ""

SLICE_2="air-subslice-happy"
SUB_HASH=$(head /dev/urandom | tr -dc 'a-f0-9' | fold -w 8 | head -n 1)

curl -sf -X POST "$MOCK_GCE_URL/clear" > /dev/null
cleanup_slice "$SLICE_2"

echo "Labeling 1 node ($FIRST_NP1) in np-t1 with 2x2x1 partition ID '$SUB_HASH'..."
kubectl label node "$FIRST_NP1" "cloud.google.com/gke-tpu-partition-2x2x1-id=$SUB_HASH" --overwrite > /dev/null

echo "Injecting MIG and 2x2x1 topology info into mock GCE..."
payload=$(printf '{"sliceName": "%s", "migName": "%s", "partitionId": "%s"}' "$SLICE_2" "$MIG_1" "$SUB_HASH")
curl -sf -X POST -H "Content-Type: application/json" -d "$payload" "$API_ENDPOINT" > /dev/null

topo_payload=$(printf '{"sliceName": "%s", "igmName": "%s", "topologies": {"%s": {"acceleratorTopology": "2x2x1", "acceleratorTopologyHealth": "HEALTHY", "instancesHealth": "ALL_HEALTHY"}}}' \
    "$SLICE_2" "$MIG_1" "$SUB_HASH")
curl -sf -X POST -H "Content-Type: application/json" -d "$topo_payload" "$TOPO_INFO_ENDPOINT" > /dev/null

YAML_2="${TMP_DIR}/${SLICE_2}.yaml"
cat <<EOF > "$YAML_2"
apiVersion: accelerator.gke.io/v1beta1
kind: Slice
metadata:
  name: $SLICE_2
spec:
  type: "tpu7x"
  topology: "2x2x1"
  partitionIds:
    - "$SUB_HASH"
EOF

echo "Creating AIR sub-slice '$SLICE_2'..."
kubectl apply -f "$YAML_2"

wait_for_slice_status "$SLICE_2" "ACTIVE" 60
verify_air_annotations "$SLICE_2"
verify_node_slice_labels "$SLICE_2" 1

echo ""
echo "Injecting delete-scoped op-status RUNNING to test 404 Optical Barrier during deletion..."
curl -sf -X POST -H "Content-Type: application/json" \
    -d "{\"sliceName\":\"$SLICE_2\",\"key\":\"op-deleteinterconnect-$SLICE_2\",\"status\":\"RUNNING\"}" \
    "$OP_STATUS_ENDPOINT" > /dev/null

echo "Deleting AIR sub-slice '$SLICE_2' (non-blocking)..."
kubectl delete -f "$YAML_2" --wait=false

echo "Verifying immediate node unlabeling while Optical Barrier blocks finalizer removal..."
wait_for_nodes_unlabeled "$SLICE_2" 30

sleep 10
if ! kubectl get slice "$SLICE_2" -n default > /dev/null 2>&1; then
    echo "  -> ERROR: Slice '$SLICE_2' was deleted before GetAcceleratorInterconnect returned 404!"
    exit 1
fi
echo "  -> Good: Slice '$SLICE_2' finalizer is still held while interconnect is DEACTIVATING."

echo "Clearing delete op-status injection so next GET finalizes deletion -> 404 Not Found..."
curl -sf -X DELETE -H "Content-Type: application/json" \
    -d "{\"sliceName\":\"$SLICE_2\",\"key\":\"op-deleteinterconnect-$SLICE_2\"}" \
    "$OP_STATUS_ENDPOINT" > /dev/null

if ! wait_for_slice_deleted "$SLICE_2" 60; then
    echo "  -> ERROR: Slice '$SLICE_2' was not deleted after 404 Optical Barrier cleared."
    exit 1
fi

echo ""
echo "✅ Test Case 2 PASSED: AIR Sub-Slice Happy Path & 404 Optical Barrier verified."
echo ""
echo "========================================================="
echo "✅ All AIR Happy Path E2E tests passed successfully!"
echo "========================================================="
