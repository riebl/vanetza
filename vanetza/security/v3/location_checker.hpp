#pragma once
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(Certificate.h)
#include <vanetza/di/injected.hpp>
#include <vanetza/security/v3/asn1_types.hpp>
#include <memory>

// forward declaration
struct Vanetza_Security2_SequenceOfIdentifiedRegion;

namespace vanetza
{

// forward declarations
struct PositionFix;
namespace geodesy { class CountryDatabase; }

namespace security
{
namespace v3
{

/**
 * LocationChecker Interface
 * Abstract base class defining the interface for location validation.
 */
class LocationChecker
{
public:
    // Returns true if the given PositionFix lies within the specified GeographicRegion.
    virtual bool valid_at_location(const asn1::EtsiTs103097Certificate& cert, const PositionFix& location) const = 0;
    virtual ~LocationChecker() = default;
};

/**
 * Always allow all the requests
 */
class AllowLocationChecker : public LocationChecker
{
public:
    bool valid_at_location(const asn1::EtsiTs103097Certificate& cert, const PositionFix& location) const override;
};

/**
 * Always deny all the requests
 */
class DenyLocationChecker : public LocationChecker
{
public:
    bool valid_at_location(const asn1::EtsiTs103097Certificate& cert, const PositionFix& location) const override;
};

/**
 * Default implementation that checks whether a position lies within a certificate's GeographicRegion.
 * Supports: no restriction, CircularRegion, RectangularRegion, PolygonalRegion, IdentifiedRegion
 * (only ISO 3166/M49 country codes).
 * For unsupported IdentifiedRegion variants, the permissive flag controls their acceptance or rejection.
 * IdentifiedRegion (ISO 3166 country codes): unsupported; returns false (conservative) unless
 * Entirely unknown region types are always rejected conservatively.
 */
class DefaultLocationChecker : public LocationChecker
{
public:
    /// countries resolve countryOnly identified regions, owned or borrowed
    explicit DefaultLocationChecker(di::Injected<const geodesy::CountryDatabase> countries);
    explicit DefaultLocationChecker(std::unique_ptr<const geodesy::CountryDatabase> countries);
    explicit DefaultLocationChecker(const geodesy::CountryDatabase& countries); ///< has to outlive this checker
    DefaultLocationChecker(DefaultLocationChecker&&) noexcept;
    DefaultLocationChecker& operator=(DefaultLocationChecker&&) noexcept;
    ~DefaultLocationChecker() override;

    /// checker without country database, i.e. no identified region can be resolved
    static DefaultLocationChecker without_countries();

    /// checker owning the embedded country data, empty if Vanetza is built without it
    static DefaultLocationChecker with_embedded_countries();

    bool valid_at_location(const asn1::EtsiTs103097Certificate& cert, const PositionFix& location) const override;

    /**
     * Accept identified regions which cannot be resolved instead of rejecting them (default).
     *
     * Countries and regions or subregions are never resolvable, these regions are only defined for the United States.
     * Without country database, no identified region is resolvable at all.
     */
    void accept_unresolvable_identified_regions(bool flag);

private:
    bool check_identified_region(const PositionFix& location, const Vanetza_Security2_SequenceOfIdentifiedRegion& seq) const;

    di::Injected<const geodesy::CountryDatabase> m_countries;
    bool m_accept_unresolvable_identified_regions = false;
};

} // namespace v3
} // namespace security
} // namespace vanetza
