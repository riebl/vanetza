#ifndef REGISTRY_HPP_QLKNHPWZ
#define REGISTRY_HPP_QLKNHPWZ

#include <boost/optional/optional.hpp>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace vanetza
{
namespace di
{

/**
 * Registry of named factories for a group of classes implementing T
 */
template<typename T, typename... Args>
class Registry
{
public:
    using Result = std::unique_ptr<T>;
    using Function = std::function<Result(Args...)>;

    /**
     * Create an instance of T using a named implementation
     * \param name of wanted implementation
     * \return created instance or nullptr if not found
     */
    Result create(const std::string& name, Args... args) const
    {
        std::unique_ptr<T> obj;
        auto found = m_functions.find(name);
        if (found != m_functions.end()) {
            obj = found->second(std::forward<Args>(args)...);
        }
        return obj;
    }

    /**
     * Create object using default implementation
     * \return created instance or nullptr if no default is configured
     */
    Result create(Args... args) const
    {
        std::unique_ptr<T> obj;
        if (m_default) {
            obj = create(*m_default, std::forward<Args>(args)...);
        }
        return obj;
    }

    /**
     * Add an implementation to registry
     * \param name of implementation
     * \param f function creating a new instance of this implementation
     * \return true if added successfully, i.e. no previous addition with same name
     */
    bool add(const std::string& name, Function f)
    {
        return m_functions.emplace(name, std::move(f)).second;
    }

    /**
     * Set default implementation
     * \param name selected default implementation
     * \return true if an implementation exists with selected name
     */
    bool configure_default(const std::string& name)
    {
        if (m_functions.find(name) != m_functions.end()) {
            m_default = name;
            return true;
        } else {
            m_default = boost::none;
            return false;
        }
    }

    /**
     * Get names of added implementations
     */
    std::vector<std::string> names() const
    {
        std::vector<std::string> result;
        result.reserve(m_functions.size());
        for (const auto& function : m_functions) {
            result.push_back(function.first);
        }
        return result;
    }

private:
    std::map<std::string, Function> m_functions;
    boost::optional<std::string> m_default;
};

} // namespace di
} // namespace vanetza

#endif /* REGISTRY_HPP_QLKNHPWZ */

