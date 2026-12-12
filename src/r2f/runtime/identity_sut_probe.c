/* Public scalar ABI used by the historical initialization observer only. */
#include <inttypes.h>
#include <stdio.h>
#include "dds/dds.h"
_Static_assert(sizeof(dds_entity_t) == 4, "entity ABI");
_Static_assert(sizeof(dds_domainid_t) == 4, "domain ABI");
_Static_assert(sizeof(dds_instance_handle_t) == 8, "instance ABI");
_Static_assert(sizeof(dds_guid_t) == 16, "guid ABI");
static dds_return_t (*const guid_api)(dds_entity_t, dds_guid_t *) = dds_get_guid;
static dds_return_t (*const iid_api)(dds_entity_t, dds_instance_handle_t *) = dds_get_instance_handle;
static dds_return_t (*const lookup_api)(dds_domainid_t, dds_entity_t *, size_t) = dds_lookup_participant;
static dds_return_t (*const children_api)(dds_entity_t, dds_entity_t *, size_t) = dds_get_children;
static dds_return_t (*const domain_api)(dds_entity_t, dds_domainid_t *) = dds_get_domainid;
static dds_entity_t (*const parent_api)(dds_entity_t) = dds_get_parent;
static dds_entity_t (*const participant_api)(dds_entity_t) = dds_get_participant;
int main(void) {
    if (!guid_api || !iid_api || !lookup_api || !children_api || !domain_api ||
        !parent_api || !participant_api) return 1;
    printf("{\"entity_size\":%zu,\"domain_size\":%zu,\"instance_size\":%zu,"
           "\"guid_size\":%zu,\"participant_topic\":%" PRId32 "}\n",
           sizeof(dds_entity_t), sizeof(dds_domainid_t), sizeof(dds_instance_handle_t),
           sizeof(dds_guid_t), (int32_t) DDS_BUILTIN_TOPIC_DCPSPARTICIPANT);
    return 0;
}
