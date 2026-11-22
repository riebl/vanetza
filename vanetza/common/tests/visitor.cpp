#include <gtest/gtest.h>
#include <vanetza/common/visitor.hpp>
#include <string>
#include <vector>

using namespace vanetza;

namespace
{

class PairVisitor
{
public:
    virtual ~PairVisitor() = default;
    virtual void visit(const std::string&, int) = 0;
};

class StoppableVisitor
{
public:
    virtual ~StoppableVisitor() = default;
    virtual bool visit(int) = 0;
};

// visits given numbers until visitor stops
void visit_numbers(StoppableVisitor& visitor, const std::vector<int>& numbers)
{
    for (int number : numbers) {
        if (!visitor.visit(number)) {
            break;
        }
    }
}

} // namespace

TEST(Visitor, forwards_arguments_to_function)
{
    std::string visited_name;
    int visited_number = 0;
    auto visitor = make_visitor<PairVisitor>([&](const std::string& name, int number) {
        visited_name = name;
        visited_number = number;
    });

    PairVisitor& interface = visitor;
    interface.visit("answer", 42);
    EXPECT_EQ("answer", visited_name);
    EXPECT_EQ(42, visited_number);
}

TEST(Visitor, result_of_function_is_result_of_visit)
{
    std::vector<int> visited;
    auto visitor = make_visitor<StoppableVisitor>([&](int number) {
        visited.push_back(number);
        return number < 2;
    });

    visit_numbers(visitor, { 1, 2, 3 });
    EXPECT_EQ((std::vector<int> { 1, 2 }), visited);
}
