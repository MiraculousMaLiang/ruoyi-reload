package com.ruoyi.common.config.serializer;

import java.io.IOException;
import java.util.Objects;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.BeanProperty;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.JsonSerializer;
import com.fasterxml.jackson.databind.SerializerProvider;
import com.fasterxml.jackson.databind.ser.ContextualSerializer;
import com.ruoyi.common.annotation.Sensitive;
import com.ruoyi.common.core.domain.model.LoginUser;
import com.ruoyi.common.enums.DesensitizedType;
import cn.dev33.satoken.stp.StpUtil;

/**
 * 数据脱敏序列化过滤（适配 Sa-Token）
 *
 * @author ruoyi
 */
public class SensitiveJsonSerializer extends JsonSerializer<String> implements ContextualSerializer
{
    private DesensitizedType desensitizedType;

    @Override
    public void serialize(String value, JsonGenerator gen, SerializerProvider serializers) throws IOException
    {
        if (desensitization())
        {
            gen.writeString(desensitizedType.desensitizer().apply(value));
        }
        else
        {
            gen.writeString(value);
        }
    }

    @Override
    public JsonSerializer<?> createContextual(SerializerProvider prov, BeanProperty property)
            throws JsonMappingException
    {
        Sensitive annotation = property.getAnnotation(Sensitive.class);
        if (Objects.nonNull(annotation) && Objects.equals(String.class, property.getType().getRawClass()))
        {
            this.desensitizedType = annotation.desensitizedType();
            return this;
        }
        return prov.findValueSerializer(property.getType(), property);
    }

    /**
     * 是否需要脱敏处理
     */
    private boolean desensitization()
    {
        try
        {
            // 使用 Sa-Token 判断是否登录
            if (!StpUtil.isLogin()) {
                return true; // 未登录用户，需要脱敏（如果是公共接口返回的数据）
            }

            // 从 Sa-Token Session 中获取用户信息
            Object userObj = StpUtil.getSession().get("loginUser");
            if (userObj instanceof LoginUser) {
                LoginUser loginUser = (LoginUser) userObj;
                // 管理员不脱敏
                return !loginUser.getUser().isAdmin();
            }

            return true; // 无法获取用户信息，安全起见进行脱敏
        }
        catch (Exception e)
        {
            return true; // 出现异常，安全起见进行脱敏
        }
    }
}
