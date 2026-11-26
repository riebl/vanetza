#include <gtest/gtest.h>
#include <vanetza/asn1/asn1c_wrapper.hpp>
#include <vanetza/asn1/octet_string.hpp>
#include <vanetza/asn1/security_profile.hpp>
#include VANETZA_ASN1_SECURITY_HEADER(SequenceOfPsidSsp.h)
#include <vanetza/common/its_aid.hpp>
#include <vanetza/security/v3/psid_ssp.hpp>

using namespace vanetza;
using namespace vanetza::security;

TEST(PsidSspV3, assign_permissions)
{
    asn1::asn1c_oer_wrapper<v3::asn1::SequenceOfPsidSsp> sequence(
        asn1::asn1_type_traits<v3::asn1::SequenceOfPsidSsp>::descriptor());
    v3::assign(*sequence, { PsidSsp { aid::CA, { 0x01, 0x00, 0x00 } }, PsidSsp { aid::DEN, {} } });

    ASSERT_EQ(2, sequence->list.count);
    const v3::asn1::PsidSsp& ca = *sequence->list.array[0];
    EXPECT_EQ(aid::CA, ca.psid);
    ASSERT_NE(nullptr, ca.ssp);
    ASSERT_EQ(Vanetza_Security2_ServiceSpecificPermissions_PR_bitmapSsp, ca.ssp->present);
    EXPECT_EQ((ByteBuffer { 0x01, 0x00, 0x00 }), asn1::to_byte_buffer(ca.ssp->choice.bitmapSsp));
    const v3::asn1::PsidSsp& den = *sequence->list.array[1];
    EXPECT_EQ(aid::DEN, den.psid);
    EXPECT_EQ(nullptr, den.ssp);
    EXPECT_TRUE(sequence.validate());
}

TEST(PsidSspV3, assign_replaces_permissions)
{
    asn1::asn1c_oer_wrapper<v3::asn1::SequenceOfPsidSsp> sequence(
        asn1::asn1_type_traits<v3::asn1::SequenceOfPsidSsp>::descriptor());
    v3::assign(*sequence, { PsidSsp { aid::CA, {} }, PsidSsp { aid::DEN, {} } });
    v3::assign(*sequence, { PsidSsp { aid::SCR, {} } });
    ASSERT_EQ(1, sequence->list.count);
    EXPECT_EQ(aid::SCR, sequence->list.array[0]->psid);
}

TEST(PsidSspV3, append_permission)
{
    asn1::asn1c_oer_wrapper<v3::asn1::SequenceOfPsidSsp> sequence(
        asn1::asn1_type_traits<v3::asn1::SequenceOfPsidSsp>::descriptor());
    v3::append(*sequence, PsidSsp { aid::CA, {} });
    v3::append(*sequence, PsidSsp { aid::SCR, { 0x01, 0xC0 } });
    ASSERT_EQ(2, sequence->list.count);
    EXPECT_EQ(aid::CA, sequence->list.array[0]->psid);
    EXPECT_EQ(aid::SCR, sequence->list.array[1]->psid);
    ASSERT_NE(nullptr, sequence->list.array[1]->ssp);
}
