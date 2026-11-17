#ifndef PROVIDER_HPP_UZ3LQ8VD
#define PROVIDER_HPP_UZ3LQ8VD

#include <functional>
#include <memory>
#include <type_traits>
#include <utility>

namespace vanetza
{

/**
 * Provides a dependency which is created only on demand, e.g. by an implementation requiring it
 */
template<typename T>
class Provider
{
    using Function = std::function<std::unique_ptr<T>()>;

    // callable creating a T without arguments
    template<typename Create>
    using EnableIfCreator = std::enable_if_t<std::is_constructible<Function, Create>::value>;

public:
    Provider() = default;

    template<typename Create, typename = EnableIfCreator<Create>>
    Provider(Create&& create) : m_create(std::forward<Create>(create))
    {
    }

    /**
     * Create the dependency
     * \return created dependency or nullptr if no creator is provided
     */
    std::unique_ptr<T> create() const
    {
        return m_create ? m_create() : nullptr;
    }

private:
    Function m_create;
};

} // namespace vanetza

#endif /* PROVIDER_HPP_UZ3LQ8VD */
