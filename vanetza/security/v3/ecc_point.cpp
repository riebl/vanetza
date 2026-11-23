#include <vanetza/asn1/byte_view.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(EccP256CurvePoint.h)
#include <vanetza/security/v3/ecc_point.hpp>
#include <boost/variant/apply_visitor.hpp>
#include <boost/variant/static_visitor.hpp>

namespace vanetza
{
namespace security
{
namespace v3
{

asn1::EccP256CurvePoint to_asn1(const EccPoint& point)
{
    struct visitor : public boost::static_visitor<asn1::EccP256CurvePoint>
    {
        asn1::EccP256CurvePoint operator()(const X_Coordinate_Only& x_only) const
        {
            asn1::EccP256CurvePoint result = {};
            result.present = Vanetza_Security2_EccP256CurvePoint_PR_x_only;
            vanetza::asn1::assign(result.choice.x_only, x_only.x);
            return result;
        }

        asn1::EccP256CurvePoint operator()(const Compressed_Lsb_Y_0& y0) const
        {
            asn1::EccP256CurvePoint result = {};
            result.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_0;
            vanetza::asn1::assign(result.choice.compressed_y_0, y0.x);
            return result;
        }

        asn1::EccP256CurvePoint operator()(const Compressed_Lsb_Y_1& y1) const
        {
            asn1::EccP256CurvePoint result = {};
            result.present = Vanetza_Security2_EccP256CurvePoint_PR_compressed_y_1;
            vanetza::asn1::assign(result.choice.compressed_y_1, y1.x);
            return result;
        }

        asn1::EccP256CurvePoint operator()(const Uncompressed& unc) const
        {
            asn1::EccP256CurvePoint result = {};
            result.present = Vanetza_Security2_EccP256CurvePoint_PR_uncompressedP256;
            vanetza::asn1::assign(result.choice.uncompressedP256.x, unc.x);
            vanetza::asn1::assign(result.choice.uncompressedP256.y, unc.y);
            return result;
        }
    };

    return boost::apply_visitor(visitor(), point);
}

} // namespace v3
} // namespace security
} // namespace vanetza
