#ifndef FACTORY_HPP_UZ3LQ8VD
#define FACTORY_HPP_UZ3LQ8VD

#include <functional>
#include <memory>
#include <type_traits>
#include <utility>

namespace vanetza
{
namespace di
{

/**
 * Creates new instances of T owned by the caller, e.g. only on demand of a consumer
 *
 * \tparam Args arguments passed by the caller to the creator, e.g. objects owned by the caller
 */
template<typename T, typename... Args>
class Factory
{
    using Function = std::function<std::unique_ptr<T>(Args...)>;

    // callable creating a T from Args
    template<typename Create>
    using EnableIfCreator = std::enable_if_t<std::is_constructible<Function, Create>::value>;

public:
    Factory() = default;

    template<typename Create, typename = EnableIfCreator<Create>>
    Factory(Create&& create) : m_create(std::forward<Create>(create))
    {
    }

    /**
     * Create an instance
     * \return created instance or nullptr if no creator is set
     */
    std::unique_ptr<T> create(Args... args) const
    {
        return m_create ? m_create(std::forward<Args>(args)...) : nullptr;
    }

    // true if a creator is set
    explicit operator bool() const noexcept
    {
        return static_cast<bool>(m_create);
    }

private:
    Function m_create;
};

} // namespace di
} // namespace vanetza

#endif /* FACTORY_HPP_UZ3LQ8VD */
