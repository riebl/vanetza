#include <vanetza/common/position_fix.hpp>
#include <vanetza/geodesy/country_database.hpp>
#include <vanetza/geodesy/m49_code.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(IdentifiedRegion.h)
#include VANETZA_ASN1_SECURITY_HEADER(SequenceOfIdentifiedRegion.h)
#include <vanetza/security/v3/asn1_types.hpp>
#include <vanetza/security/v3/distance.hpp>
#include <vanetza/security/v3/geometry.hpp>
#include <vanetza/security/v3/location_checker.hpp>
#include <algorithm>
#include <array>
#include <cstdint>
#include <utility>

namespace vanetza
{
namespace security
{
namespace v3
{

namespace
{

// European Union "27 countries as of 31 January 2020" (TS 103 097 V2.2.1 clause 6)
constexpr std::uint16_t eu27 = 65535;
constexpr std::array<std::uint16_t, 27> eu27_members = {
    40, 56, 100, 191, 196, 203, 208, 233, 246, 250, 276, 300, 348, 372,
    380, 428, 440, 442, 470, 528, 616, 620, 642, 703, 705, 724, 752 };

bool is_inside(const geodesy::CountryDatabase& countries, std::uint16_t country, const geodesy::GeodeticPosition& pos)
{
    if (country == eu27) {
        return std::any_of(eu27_members.begin(), eu27_members.end(), [&countries, &pos](std::uint16_t member) {
            return countries.is_inside(geodesy::M49Code(member), pos);
        });
    } else {
        return countries.is_inside(geodesy::M49Code(country), pos);
    }
}

} // namespace

bool AllowLocationChecker::valid_at_location(const asn1::EtsiTs103097Certificate&, const PositionFix&) const
{
    return true;
}

bool DenyLocationChecker::valid_at_location(const asn1::EtsiTs103097Certificate&, const PositionFix&) const
{
    return false;
}

DefaultLocationChecker::DefaultLocationChecker(di::Injected<const geodesy::CountryDatabase> countries) :
    m_countries(std::move(countries))
{
}

DefaultLocationChecker::DefaultLocationChecker(std::unique_ptr<const geodesy::CountryDatabase> countries) :
    DefaultLocationChecker(di::Injected<const geodesy::CountryDatabase> { std::move(countries) })
{
}

DefaultLocationChecker::DefaultLocationChecker(const geodesy::CountryDatabase& countries) :
    DefaultLocationChecker(di::Injected<const geodesy::CountryDatabase> { countries })
{
}

DefaultLocationChecker::DefaultLocationChecker(DefaultLocationChecker&&) noexcept = default;
DefaultLocationChecker& DefaultLocationChecker::operator=(DefaultLocationChecker&&) noexcept = default;
DefaultLocationChecker::~DefaultLocationChecker() = default;

DefaultLocationChecker DefaultLocationChecker::without_countries()
{
    return DefaultLocationChecker { di::Injected<const geodesy::CountryDatabase> {} };
}

DefaultLocationChecker DefaultLocationChecker::with_embedded_countries()
{
    return DefaultLocationChecker {
        std::make_unique<const geodesy::CountryDatabase>(geodesy::CountryDatabase::embedded()) };
}

void DefaultLocationChecker::accept_unresolvable_identified_regions(bool flag)
{
    m_accept_unresolvable_identified_regions = flag;
}

bool DefaultLocationChecker::valid_at_location(const asn1::EtsiTs103097Certificate& cert, const PositionFix& location) const
{
    const asn1::GeographicRegion* region = cert.toBeSigned.region;
    if (region) {
        switch (region->present) {
            case Vanetza_Security2_GeographicRegion_PR_circularRegion:
                return is_inside(location, region->choice.circularRegion);
            case Vanetza_Security2_GeographicRegion_PR_rectangularRegion:
                return is_inside(location, region->choice.rectangularRegion);
            case Vanetza_Security2_GeographicRegion_PR_polygonalRegion:
                return is_inside(location, region->choice.polygonalRegion);
            case Vanetza_Security2_GeographicRegion_PR_identifiedRegion:
                return check_identified_region(location, region->choice.identifiedRegion);
            default:
                // unknown or future region restriction type — reject conservatively
                return false;
        }
    } else {
        // no region restriction applies
        return true;
    }
}

bool DefaultLocationChecker::check_identified_region(const PositionFix& location, const Vanetza_Security2_SequenceOfIdentifiedRegion& seq) const
{
    if (!m_countries || m_countries->empty())
    {
        // lacking database for country checks
        return m_accept_unresolvable_identified_regions;
    }

    // reject any region by default
    bool accepted = false;

    for (int i = 0; i < seq.list.count; ++i) {
        const auto* entry = seq.list.array[i];
        if (!entry) {
            continue;
        }

        if (entry->present == Vanetza_Security2_IdentifiedRegion_PR_countryOnly) {
            const geodesy::GeodeticPosition pos(location.latitude, location.longitude);
            if (is_inside(*m_countries, static_cast<std::uint16_t>(entry->choice.countryOnly), pos)) {
                return true;
            }
        } else {
            // may accept because of unsupported identified region
            accepted = m_accept_unresolvable_identified_regions;
        }
    }

    return accepted;
}

} // namespace v3
} // namespace security
} // namespace vanetza
