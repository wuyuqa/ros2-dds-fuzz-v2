// Exercise the real exported C ABI with synthetic endpoint objects; no DDS.
#include R2F_PROVIDER_SOURCE
#include <cassert>
#include <iostream>
using namespace eprosima::fastdds;
using Result = r2f_fastdds_peer_result_v1;
rtps::GUID_t guid(uint8_t n) {
    rtps::GUID_t value;
    value.guidPrefix.value[0] = n;
    value.entityId.value[3] = 4;
    return value;
}
std::unique_ptr<rtps::Proxy> locator(uint8_t n) {
    std::unique_ptr<rtps::Proxy> value(new rtps::Proxy);
    value->id = guid(n);
    return value;
}
int writer(rtps::RTPSWriter& native, uint8_t* bytes, uint64_t capacity, Result& result) {
    dds::DataWriterImpl impl{&native};
    dds::DataWriter endpoint{&impl};
    return r2f_fastdds_peer_writer_v1(&endpoint, bytes, capacity, &result, sizeof(result));
}
int reader(rtps::RTPSReader& native, uint8_t* bytes, uint64_t capacity, Result& result) {
    dds::DataReaderImpl impl{&native};
    dds::DataReader endpoint{&impl};
    return r2f_fastdds_peer_reader_v1(&endpoint, bytes, capacity, &result, sizeof(result));
}
int main() {
    Result result{};
    uint8_t bytes[64];
    rtps::StatelessWriter w;
    w.id = guid(9);
    w.matched_local_readers_.push_back(locator(3));
    w.matched_datasharing_readers_.push_back(locator(1));
    w.matched_remote_readers_.push_back(locator(2));
    w.matched_remote_readers_.push_back(locator(3)); // same GUID across transports
    w.matched_readers_pool_.push_back(locator(7)); // unused pool must be excluded
    std::memset(bytes, 0xcc, sizeof(bytes));
    assert(writer(w, bytes, 2, result) == 4); // no partial copy on a short buffer
    assert(result.complete == 0 && result.copied == 0 && result.required_count == 3);
    for (auto byte : bytes) assert(byte == 0xcc);
    const auto sizing_ordinal = result.snapshot_ordinal;
    // Retry must capture new state, never stitch to the sizing observation.
    w.matched_remote_readers_.push_back(locator(4));
    assert(writer(w, bytes, 4, result) == 0);
    assert(result.complete == 1 && result.copied == 4 && result.required_count == 4);
    assert(result.snapshot_ordinal > sizing_ordinal && result.local_guid[0] == 9);
    assert(bytes[0] == 1 && bytes[16] == 2 && bytes[32] == 3 && bytes[48] == 4);
    w.matched_local_readers_.clear();
    w.matched_datasharing_readers_.clear();
    w.matched_remote_readers_.clear();
    assert(writer(w, nullptr, 0, result) == 0 && result.complete == 1 && result.copied == 0);
    auto broken = locator(6); broken->fail = true;
    w.matched_remote_readers_.push_back(std::move(broken));
    assert(writer(w, bytes, 4, result) == 5 && result.complete == 0 && result.copied == 0);
    assert(result.required_count == 0 && result.snapshot_ordinal == 0);
    w.attrs.reliabilityKind = rtps::RELIABLE;
    assert(writer(w, bytes, 4, result) == 2 && result.complete == 0);

    rtps::StatelessReader r;
    r.id = guid(8);
    r.matched_writers_.push_back({guid(2)});
    r.matched_writers_.push_back({guid(1)});
    r.matched_writers_.push_back({guid(2)});
    assert(reader(r, bytes, 4, result) == 0 && result.complete == 1 && result.copied == 2);
    assert(bytes[0] == 1 && bytes[16] == 2 && result.local_guid[0] == 8);
    assert(reader(r, nullptr, 0, result) == 4 && result.copied == 0 && result.required_count == 2);
    r.matched_writers_.clear();
    assert(reader(r, nullptr, 0, result) == 0 && result.complete == 1 && result.copied == 0);
    r.attrs.reliabilityKind = rtps::RELIABLE;
    assert(reader(r, bytes, 4, result) == 2 && result.complete == 0);

    // Preserve reliable/stateful semantics, including asymmetric alive filters.
    rtps::Proxy alive, dead;
    alive.id = guid(1); dead.id = guid(2); dead.alive = false;
    rtps::StatefulWriter sw; sw.attrs.reliabilityKind = rtps::RELIABLE;
    sw.matched_local_readers_.push_back(&alive);
    sw.matched_remote_readers_.push_back(&dead);
    assert(writer(sw, bytes, 4, result) == 0 && result.copied == 2);
    rtps::StatefulReader sr; sr.attrs.reliabilityKind = rtps::RELIABLE;
    sr.matched_writers_ = {&dead, &alive};
    assert(reader(sr, bytes, 4, result) == 0 && result.copied == 1 && bytes[0] == 1);
    sr.is_alive_ = false;
    assert(reader(sr, bytes, 4, result) == 0 && result.copied == 0 && result.complete == 1);
    sw.attrs.reliabilityKind = sr.attrs.reliabilityKind = rtps::BEST_EFFORT;
    assert(writer(sw, bytes, 4, result) == 2 && result.complete == 0);
    assert(reader(sr, bytes, 4, result) == 2 && result.complete == 0);
    rtps::RTPSWriter other_writer;
    rtps::RTPSReader other_reader;
    assert(writer(other_writer, bytes, 4, result) == 2 && result.complete == 0);
    assert(reader(other_reader, bytes, 4, result) == 2 && result.complete == 0);
    dds::DataWriter disabled_writer{nullptr};
    dds::DataReader disabled_reader{nullptr};
    assert(r2f_fastdds_peer_writer_v1(&disabled_writer, bytes, 4, &result, sizeof(result)) == 3);
    assert(r2f_fastdds_peer_reader_v1(&disabled_reader, bytes, 4, &result, sizeof(result)) == 3);
    std::cout << "stateless/reliable C ABI membership, retry, failure and unsupported checks passed; synthetic only\n";
}
