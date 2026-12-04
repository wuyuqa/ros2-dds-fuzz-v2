// Synthetic typed entities for exercising the real provider C ABI without DDS.
// These are test doubles, never vendor ABI or runtime qualification evidence.
#pragma once
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <vector>
namespace eprosima {
namespace fastrtps { using RecursiveTimedMutex = std::recursive_mutex; }
namespace fastdds { namespace rtps {
enum ReliabilityKind_t { BEST_EFFORT, RELIABLE };
struct GUID_t {
    struct { uint8_t value[12]{}; } guidPrefix;
    struct { uint8_t value[4]{}; } entityId;
};
struct Attr { ReliabilityKind_t reliabilityKind = BEST_EFFORT; };
struct Proxy {
    GUID_t id;
    bool alive = true;
    bool fail = false;
    const GUID_t& guid() const { return id; }
    bool is_alive() const { return alive; }
    const GUID_t& remote_guid() const {
        if (fail) throw std::runtime_error("synthetic capture failure");
        return id;
    }
};
class Entity {
public:
    virtual ~Entity() = default;
    Attr attrs;
    GUID_t id;
    std::recursive_mutex mutex;
    auto& getMutex() { return mutex; }
    const auto& getGuid() const { return id; }
    const auto& getAttributes() const { return attrs; }
};
class RTPSWriter : public Entity {};
class RTPSReader : public Entity {};
class StatefulWriter : public RTPSWriter {
public:
    std::vector<Proxy*> matched_local_readers_, matched_datasharing_readers_, matched_remote_readers_;
};
class StatefulReader : public RTPSReader {
public:
    bool is_alive_ = true;
    std::vector<Proxy*> matched_writers_;
};
class StatelessWriter : public RTPSWriter {
public:
    std::vector<std::unique_ptr<Proxy>> matched_local_readers_, matched_datasharing_readers_,
        matched_remote_readers_, matched_readers_pool_;
};
class StatelessReader : public RTPSReader {
public:
    struct RemoteWriterInfo_t { GUID_t guid; };
    std::vector<RemoteWriterInfo_t> matched_writers_;
};
} namespace dds {
struct DataWriterImpl { rtps::RTPSWriter* writer_; };
struct DataReaderImpl { rtps::RTPSReader* reader_; };
struct DataWriter { DataWriterImpl* impl_; };
struct DataReader { DataReaderImpl* impl_; };
}}}
namespace eprosima { namespace fastrtps { namespace rtps = ::eprosima::fastdds::rtps; }}
