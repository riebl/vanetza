#pragma once

#include <utility>

namespace vanetza
{
namespace detail
{

template<typename Visitor, typename Function, typename Method>
class FunctionVisitor;

// overrides the visitor's visit method by forwarding its arguments to a function
template<typename Visitor, typename Function, typename Result, typename Class, typename... Args>
class FunctionVisitor<Visitor, Function, Result (Class::*)(Args...)> : public Visitor
{
public:
    explicit FunctionVisitor(Function function) : m_function(std::move(function)) {}

    Result visit(Args... args) override
    {
        return m_function(std::forward<Args>(args)...);
    }

private:
    Function m_function;
};

} // namespace detail

/**
 * Create a visitor calling a function, e.g. a lambda, by its visit method
 *
 * \tparam Visitor interface declaring a single virtual visit method
 * \param function called with the arguments of visit, its result is the result of visit
 * \return visitor implementing Visitor
 */
template<typename Visitor, typename Function>
detail::FunctionVisitor<Visitor, Function, decltype(&Visitor::visit)> make_visitor(Function function)
{
    return detail::FunctionVisitor<Visitor, Function, decltype(&Visitor::visit)>(std::move(function));
}

} // namespace vanetza
